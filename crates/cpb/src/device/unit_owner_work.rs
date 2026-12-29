// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of what the group owner's work on a device leaves when something else comes between: a call
//! while a change goes on, a group copy given only in part, an owner key update of another device, and
//! records that fail.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::events::Event;
use super::names::{RecordKind, Role, StopReason, StoreOperation};
use super::store::StoreQueue;
use super::transfers::EndReason;
use super::unit_group_support::TEST_EPOCH;
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::{START, poll_message};
use super::unit_state::{LATER, anyone};
use super::unit_support::*;
use crate::codec::{MessageKind, Number};
use crate::status::Status;

/// The epoch after the first of the tests.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The position of a new device in a test.
const NEW_DEVICE: usize = 3;
/// The bytes of the first part of a group copy given in two.
const FIRST_PART: usize = 20;
/// The time of a call after the start.
const CALL_TIME: u64 = START + 7;
/// The time at which records that failed are tried again.
const RETRY: u64 = CALL_TIME + 1;
/// Bytes of `CPB_RECORD_REMOVED`: its header and a number.
const REMOVED_LENGTH: usize = 8;
/// A boot count with others after it.
const FIRST_COUNT: Number = Number::FIRST;
/// The longest transfer a test opens.
const TRANSFER_LENGTH: u32 = 1 << 10;
/// The application protocol of a transfer.
const PROTOCOL: u16 = 3;
/// The number of a group state that removed a device.
const REMOVED_BY: Number = Number::of(4);

/// The devices of a group whose host approved a group state, with the group copy of it.
fn devices_with_copy<'m>(memories: &'m mut [Memory], keys: &OwnerKeys) -> (Vec<Node<'m>>, Vec<Storage>, Vec<u8>) {
    let (mut nodes, mut storages, _) = started_devices(memories, managing_config());
    approve_state(&mut nodes[HOST], &mut storages[HOST], keys);
    bring_up(&mut nodes, &mut storages);
    let copy = storages[HOST].copy.clone().unwrap();
    (nodes, storages, copy)
}

/// Gives `core` the first part of `copy`.
fn begin_copy(core: &mut Core<'_>, copy: &[u8], next: &[u8]) -> Result<(), Status> {
    core.take_group_copy(START, u64::try_from(copy.len()).unwrap(), 0, &copy[..FIRST_PART], next)
}

/// Gives `core` what is left of `copy` after its first part.
fn end_copy(core: &mut Core<'_>, copy: &[u8], next: &[u8]) -> Result<(), Status> {
    let place = u64::try_from(FIRST_PART).unwrap();
    core.take_group_copy(START, u64::try_from(copy.len()).unwrap(), place, &copy[FIRST_PART..], next)
}

/// The owner key update that `core` made and sends to all devices.
fn made_update(core: &mut Core<'_>) -> Vec<u8> {
    poll_message(core).map(|sent| sent.bytes).filter(|bytes| kind_of(bytes) == MessageKind::OwnerKeyUpdate).unwrap()
}

/// The kind of the message `bytes`.
fn kind_of(bytes: &[u8]) -> MessageKind {
    crate::codec::read_message_header(bytes).unwrap().kind
}

#[test]
fn a_group_is_created_only_on_a_device_without_one_and_without_a_record_half_given_back() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let suite = u32::from(first_suite().value());
    let create = |core: &mut Core<'_>| core.create_group(suite, keys.public(0), keys.public(1));
    let (nodes, storages, copy) = devices_with_copy(&mut memories, &keys);
    drop(nodes);
    // The records of a group member and of a host, before a session takes them.
    for storage in [&storages[FIRST], &storages[HOST]] {
        let mut memory = Memory::new(&config, 0);
        let mut core = memory.core(config);
        storage.load_into(&mut core);
        assert_eq!(create(&mut core), Err(Status::WrongState));
        assert_eq!(begin_copy(&mut core, &copy, keys.next(0)), Err(Status::WrongState));
    }
    // A record that is given back in part, and a device the group owner removed.
    let mut memory = Memory::new(&config, 0);
    let (mut node, _) = new_device(&mut memory, config, NEW_DEVICE);
    node.core.load_record(RecordKind::Removed.value(), 0, u64::try_from(REMOVED_LENGTH).unwrap(), 0, &[0]).unwrap();
    assert_eq!(create(&mut node.core), Err(Status::WrongState));
    assert_eq!(begin_copy(&mut node.core, &copy, keys.next(0)), Err(Status::WrongState));
    let mut memory = Memory::new(&config, 0);
    let (mut node, _) = new_device(&mut memory, config, NEW_DEVICE);
    let mut removed = [0; REMOVED_LENGTH];
    let length = super::records::encode_removed(REMOVED_BY, &mut removed).unwrap();
    load_at(&mut node.core, RecordKind::Removed, 0, &removed[..length], length).unwrap();
    assert_eq!(create(&mut node.core), Err(Status::WrongState));
    assert_eq!(begin_copy(&mut node.core, &copy, keys.next(0)), Err(Status::WrongState));
}

#[test]
fn nothing_is_written_of_a_group_before_the_device_key_is() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(1)).unwrap();
    let suite = u32::from(first_suite().value());
    assert!(core.generate_device_key(suite).is_err());
    store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    core.create_group(suite, keys.public(0), keys.public(1)).unwrap();
    keys.answer(&mut core);
    let polled = poll_record(&mut core).unwrap();
    assert_eq!(polled.kind, RecordKind::DeviceKey);
    core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
    let next = poll_record(&mut core);
    assert!(next.is_none_or(|polled| polled.kind == RecordKind::DeviceKey));
}

#[test]
fn no_copy_is_taken_while_a_change_or_records_of_one_go_on() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, copy) = devices_with_copy(&mut memories, &keys);
    let next = keys.next(0);
    let refused = Err(Status::WrongState);
    // While the records of a group state are written.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let later = storages[HOST].copy.clone().unwrap();
    settle(&mut nodes);
    assert_eq!(nodes[FIRST].core.state().group_state_number, Some(LATER));
    assert_eq!(begin_copy(&mut nodes[FIRST].core, &copy, next), refused);
    settle_stored(&mut nodes, &mut storages);
    assert_eq!(nodes[FIRST].core.state().group_state_number, Some(LATER.plus(1)));
    // While the copy before is taken, and while the group owner is asked for signatures.
    let member = &mut nodes[FIRST];
    begin_copy(&mut member.core, &later, next).unwrap();
    end_copy(&mut member.core, &later, next).unwrap();
    assert_eq!(begin_copy(&mut member.core, &later, next), refused);
    storages[FIRST].store_all(member);
    member.core.update_owner_key(START, next, keys.next(1)).unwrap();
    assert_eq!(begin_copy(&mut member.core, &later, next), refused);
    let id = member.core.poll_signature_request().unwrap().unwrap().request_id;
    member.core.cancel_signature_request(id).unwrap();
    begin_copy(&mut member.core, &later, next).unwrap();

    // While the records of a copy that leads nowhere any more are deleted, and those of a host that is one
    // no longer.
    let mut other_memory = Memory::new(&config, 0);
    let mut other_storage = storages[HOST].clone();
    let mut other = other_storage.start(&mut other_memory, config);
    other_storage.store_all(&mut other);
    update(&mut other, &keys, 0);
    other_storage.store_all(&mut other);
    let update = made_update(&mut other.core);
    for device in [FIRST, HOST] {
        let node = &mut nodes[device];
        give(&mut node.core, &anyone(), &update).unwrap();
        let mut deletes = false;
        loop {
            node.take_events();
            let Some(polled) = poll_record(&mut node.core) else { break };
            let is_deletion = polled.operation == StoreOperation::Delete;
            if is_deletion || node.core.state().epoch == TEST_EPOCH {
                assert_eq!(begin_copy(&mut node.core, &later, next), refused, "{device}");
            }
            deletes |= is_deletion;
            storages[device].confirm(&mut node.core, polled);
        }
        assert!(deletes);
        assert_eq!(node.core.state().role, Role::Member);
        begin_copy(&mut node.core, &later, next).unwrap();
    }
}

#[test]
fn a_copy_given_in_part_does_not_go_on_after_another_work_of_the_group_owner() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, copy) = devices_with_copy(&mut memories, &keys);
    let next = keys.next(0);
    let cancel = |core: &mut Core<'_>| {
        let id = core.poll_signature_request().unwrap().unwrap().request_id;
        core.cancel_signature_request(id).unwrap();
    };
    let gone = Err(Status::InvalidArgument);
    let mut memory = Memory::new(&config, 0);
    let (mut new, _) = new_device(&mut memory, config, NEW_DEVICE);
    begin_copy(&mut new.core, &copy, next).unwrap();
    new.core.create_group(u32::from(first_suite().value()), keys.public(0), keys.public(1)).unwrap();
    cancel(&mut new.core);
    assert_eq!(end_copy(&mut new.core, &copy, next), gone);

    let member = &mut nodes[FIRST];
    begin_copy(&mut member.core, &copy, next).unwrap();
    end_copy(&mut member.core, &copy, next).unwrap();
    storages[FIRST].store_all(member);
    begin_copy(&mut member.core, &copy, next).unwrap();
    member.core.update_owner_key(START, next, keys.next(1)).unwrap();
    cancel(&mut member.core);
    assert_eq!(end_copy(&mut member.core, &copy, next), gone);
    begin_copy(&mut member.core, &copy, next).unwrap();
    member.core.sign_group_closure(next).unwrap();
    cancel(&mut member.core);
    assert_eq!(end_copy(&mut member.core, &copy, next), gone);
    // Nor in another epoch.
    begin_copy(&mut nodes[SECOND].core, &copy, next).unwrap();
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    settle_stored(&mut nodes, &mut storages);
    assert_eq!(nodes[SECOND].core.state().epoch, NEXT_EPOCH);
    assert_eq!(end_copy(&mut nodes[SECOND].core, &copy, next), gone);
}

#[test]
fn a_record_that_failed_waits_for_the_next_time_and_its_change_goes_on() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    host.core.draft_begin().unwrap();
    host.core.approve_draft(START, &keys.owner_of(&host.core)).unwrap();
    keys.answer(&mut host.core);
    assert_eq!(storage.store_next(&mut host.core), Some((RecordKind::ApprovedChange, 0, false)));
    assert_eq!(Storage::fail_next(&mut host.core), Some(RecordKind::GroupCopy));
    assert!(poll_record(&mut host.core).is_none());
    host.core.handle_timeout(RETRY).unwrap();
    // All of it is written but the deletion of what was approved.
    loop {
        host.take_events();
        let polled = poll_record(&mut host.core).unwrap();
        let ends = polled.kind == RecordKind::ApprovedChange;
        let result = if ends { Status::StorageFailed } else { Status::Ok };
        assert_eq!(ends, polled.operation == StoreOperation::Delete);
        host.core.confirm_store(polled.store_id, result.value(), 0).unwrap();
        if ends {
            break;
        }
    }
    assert_eq!(host.core.state().group_state_number, Some(LATER));
    // It fails once more with the next change approved, which stays.
    host.core.draft_begin().unwrap();
    host.core.approve_draft(RETRY, &keys.owner_of(&host.core)).unwrap();
    keys.answer(&mut host.core);
    host.core.handle_timeout(RETRY).unwrap();
    assert_eq!(Storage::fail_next(&mut host.core), Some(RecordKind::ApprovedChange));
    host.core.handle_timeout(RETRY).unwrap();
    let mut written = Vec::new();
    host.take_events();
    while let Some(polled) = poll_record(&mut host.core) {
        host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        written.push((polled.kind, polled.operation == StoreOperation::Delete));
        host.take_events();
    }
    assert_eq!(written[..2], [(RecordKind::ApprovedChange, true), (RecordKind::ApprovedChange, false)]);
    assert_eq!(host.core.state().group_state_number, Some(LATER.plus(1)));
}

#[test]
fn a_signature_that_is_cancelled_is_logged_at_the_time_of_the_call_and_each_request_has_its_number() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _, copy) = devices_with_copy(&mut memories, &keys);
    let host = &mut nodes[HOST].core;
    let mut calls: Vec<(&str, u64)> = Vec::new();
    let mut numbers = Vec::new();
    let mut cancel = |core: &mut Core<'_>, name, time| {
        while core.poll_log().unwrap().is_some() {}
        let id = core.poll_signature_request().unwrap().unwrap().request_id;
        core.cancel_signature_request(id).unwrap();
        let mut logged = core::iter::from_fn(|| core.poll_log().unwrap());
        let record = logged.find(|record| record.status == Status::SignatureCancelled).unwrap();
        assert_eq!(record.time, time, "{name}");
        assert!(!numbers.contains(&id), "{name}");
        numbers.push(id);
        calls.push((name, time));
    };
    host.update_owner_key(CALL_TIME, keys.next(0), keys.next(1)).unwrap();
    cancel(host, "update", CALL_TIME);
    host.draft_begin().unwrap();
    host.approve_draft(RETRY, &keys.owner_of(host)).unwrap();
    cancel(host, "draft", RETRY);
    assert_eq!(calls.len(), 2);
    // A copy that is refused is logged with its time too.
    let mut memory = Memory::new(&config, 0);
    let (mut new, _) = new_device(&mut memory, config, NEW_DEVICE);
    let length = u64::try_from(copy.len()).unwrap();
    let refused = new.core.take_group_copy(CALL_TIME, length, 0, &copy, keys.next(1));
    assert_eq!(refused, Err(Status::Discarded));
    assert_eq!(new.core.last_error().unwrap().time, CALL_TIME);
    // Nothing more comes after its last part.
    assert_eq!(new.core.take_group_copy(CALL_TIME, length, length, &[], keys.next(1)), Err(Status::InvalidArgument));
}

#[test]
fn a_host_that_another_device_moves_on_drops_all_it_had_begun_and_has_none_of_it_as_a_host_again() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut approving_memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, copy) = devices_with_copy(&mut memories, &keys);
    let mut other_memory = Memory::new(&config, 0);
    let mut other_storage = storages[HOST].clone();
    let mut other = other_storage.start(&mut other_memory, config);
    other_storage.store_all(&mut other);
    update(&mut other, &keys, 0);
    other_storage.store_all(&mut other);
    let message = made_update(&mut other.core);
    let copy_of_other = other_storage.copy.clone().unwrap();
    assert_ne!(copy, copy_of_other);

    // It has a draft and waits for the signature of a group closure, or what it approved is being written:
    // before that is done nothing is approved, so the update of another device is taken.
    let mut approving_storage = storages[HOST].clone();
    let mut approving = approving_storage.start(&mut approving_memory, config);
    approving_storage.store_all(&mut approving);
    approving.core.draft_begin().unwrap();
    approving.core.approve_draft(START, &keys.owner_of(&approving.core)).unwrap();
    keys.answer(&mut approving.core);
    let lent = poll_record(&mut approving.core).unwrap();
    assert_eq!((lent.kind, lent.operation), (RecordKind::ApprovedChange, StoreOperation::Write));
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    host.core.draft_begin().unwrap();
    host.core.sign_group_closure(keys.next(0)).unwrap();
    let closure = host.core.poll_signature_request().unwrap().unwrap().request_id;
    for node in [&mut *host, &mut approving] {
        give(&mut node.core, &anyone(), &message).unwrap();
    }
    approving_storage.put(lent.kind, lent.index, lent.bytes);
    approving.core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
    for (node, storage) in [(&mut *host, &mut *storage), (&mut approving, &mut approving_storage)] {
        storage.store_all(node);
        let state = node.core.state();
        assert_eq!((state.role, state.epoch), (Role::Member, NEXT_EPOCH));
        for kind in [RecordKind::ApprovedChange, RecordKind::FullGroupState, RecordKind::RecoveryKeyProof] {
            assert!(!storage.has(kind), "{kind:?}");
        }
        assert!(node.core.poll_signature_request().unwrap().is_none());
    }
    assert_eq!(host.core.cancel_signature_request(closure), Err(Status::InvalidArgument));

    // It becomes the host again from the copy of the other device.
    let length = u64::try_from(copy_of_other.len()).unwrap();
    host.core.take_group_copy(START, length, 0, &copy_of_other, keys.next(1)).unwrap();
    storage.store_all(host);
    update(host, &keys, 1);
    storage.store_all(host);
    assert_eq!(host.core.state().role, Role::HostWithoutGroupState);
    assert_eq!(host.core.draft_find_member(host.device().as_bytes()), Err(Status::WrongState), "no draft is left");
    host.core.sign_group_closure(keys.next(2)).unwrap();
    assert_eq!(keys.answer(&mut host.core), [(MessageKind::GroupClosure, super::session::SIGNING_KEY_RECOVERY)]);
}

#[test]
fn the_group_state_approved_ends_the_transfers_and_the_draft_and_waits_for_the_certificate_before() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let member = nodes[FIRST].device();
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    host.core.open_transfer(START, member.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    host.take_events();
    host.events.clear();
    host.core.draft_begin().unwrap();
    host.core.approve_draft(START, &keys.owner_of(&host.core)).unwrap();
    keys.answer(&mut host.core);
    // Up to the first group state certificate of it, whose record fails.
    while host.core.state().group_state_number != Some(LATER) {
        host.take_events();
        storage.store_next(&mut host.core).unwrap();
    }
    host.take_events();
    let ended = host.events.iter().find_map(|event| match event {
        Event::TransferEnded { reason, .. } => Some(*reason),
        _ => None,
    });
    assert_eq!(ended, Some(EndReason::GroupStateChanged));
    assert_eq!(host.core.draft_find_member(member.as_bytes()), Err(Status::WrongState));
    let certificate = loop {
        let polled = poll_record(&mut host.core).unwrap();
        if polled.kind == RecordKind::GroupStateCertificate {
            break polled;
        }
        storage.confirm(&mut host.core, polled);
    };
    host.core.draft_begin().unwrap();
    host.core.approve_draft(START, &keys.owner_of(&host.core)).unwrap();
    keys.answer(&mut host.core);
    host.core.confirm_store(certificate.store_id, Status::StorageFailed.value(), 0).unwrap();
    storage.store_all(host);
    host.core.handle_timeout(RETRY).unwrap();
    storage.store_all(host);
    assert_eq!(host.core.state().group_state_number, Some(LATER.plus(1)));
    assert!(host.core.state().ready);
}

#[test]
fn a_device_with_its_last_boot_count_stops_as_it_takes_what_the_group_owner_approved() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, copy) = devices_with_copy(&mut memories, &keys);
    // The first group state of a new host, and an owner key update on the host.
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    create(&mut new, &keys);
    storage.store_all(&mut new);
    draft_first(&mut new.core);
    new.core.approve_draft(START, &keys.owner_of(&new.core)).unwrap();
    keys.answer(&mut new.core);
    nodes[HOST].core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    keys.answer(&mut nodes[HOST].core);
    for (node, storage) in [(&mut new, &mut storage), (&mut nodes[HOST], &mut storages[HOST])] {
        node.core.boot_count = Some(Number::LAST);
        node.take_events();
        node.events.clear();
        storage.store_all(node);
        let state = node.core.state();
        assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::BootCountExhausted));
        assert!(poll_message(&mut node.core).is_none());
    }
    // A device that ends its session needs no boot count.
    let other = nodes[SECOND].device();
    let member = &mut nodes[FIRST];
    let whole = u64::try_from(copy.len()).unwrap();
    member.core.take_group_copy(START, whole, 0, &copy, keys.next(0)).unwrap();
    storages[FIRST].store_all(member);
    member.core.boot_count = Some(Number::LAST);
    member.core.open_transfer(START, other.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    update(member, &keys, 0);
    storages[FIRST].store_all(member);
    let state = member.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::HostWithoutGroupState, StopReason::None));
    assert!(member.events.iter().any(|event| matches!(event, Event::TransferEnded { .. })));
    assert!(poll_message(&mut member.core).is_none());
}

#[test]
fn a_change_waits_until_the_tables_have_room_for_what_it_brings() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let cases = [
        // An event more than one stands for the end of the last session.
        (false, FIRST_COUNT, 1),
        (true, FIRST_COUNT, 1),
        (false, Number::LAST, 1),
        (true, Number::LAST, 2),
    ];
    for (new, boot_count, events) in cases {
        let mut memory = Memory::new(&config, 0);
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        let (mut created, mut created_storage) = new_device(&mut memory, config, NEW_DEVICE);
        create(&mut created, &keys);
        created_storage.store_all(&mut created);
        draft_first(&mut created.core);
        let (node, storage) =
            if new { (&mut created, &mut created_storage) } else { (&mut nodes[HOST], &mut storages[HOST]) };
        if !new {
            node.core.draft_begin().unwrap();
        }
        node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
        keys.answer(&mut node.core);
        node.take_events();
        node.core.boot_count = Some(boot_count);
        fill_events(&mut node.core);
        let before = node.core.state().group_state_number;
        while storage.store_next(&mut node.core).is_some() {}
        for _ in 0..events {
            assert!(poll_record(&mut node.core).is_none(), "{new} {boot_count:?}");
            assert_eq!(node.core.state().group_state_number, before, "{new} {boot_count:?}");
            node.core.poll_event().unwrap().unwrap();
        }
        node.core.handle_timeout(START).unwrap();
        assert_ne!(node.core.state().group_state_number, before, "{new} {boot_count:?}");
    }
    // The session of a new host needs room for its record as well.
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    keys.answer(&mut node.core);
    fill_events(&mut node.core);
    while storage.store_next(&mut node.core).is_some() {}
    fill_records(&mut node.core);
    node.core.poll_event().unwrap().unwrap();
    node.core.handle_timeout(START).unwrap();
    assert_eq!(node.core.state().role, Role::HostWithoutGroupState);
    StoreQueue::unqueue(node.core.store_table, |_| true);
    node.core.handle_timeout(START).unwrap();
    assert_eq!(node.core.state().role, Role::Host);
}

/// What becomes of the group copy of a change that something else ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CopyOfDropped {
    /// The application says before the change ends that it could not save it.
    FailedBefore,
    /// It says so after that.
    FailedAfter,
    /// It saves it after that.
    SavedAfter,
    /// The application has not asked for it yet.
    NotPolled,
}

/// All of them.
const COPIES_OF_DROPPED: [CopyOfDropped; 4] =
    [CopyOfDropped::FailedBefore, CopyOfDropped::FailedAfter, CopyOfDropped::SavedAfter, CopyOfDropped::NotPolled];

/// Has `node` begin what `act` approves up to its group copy, gives it `message` from the network, which ends
/// it, and writes every record at the same time: what was approved is deleted.
fn end_approved(
    (node, storage): (&mut Node<'_>, &mut Storage),
    keys: &OwnerKeys,
    act: &dyn Fn(&mut Core<'_>),
    copy: CopyOfDropped,
    message: &[u8],
) {
    act(&mut node.core);
    keys.answer(&mut node.core);
    assert_eq!(storage.store_next(&mut node.core), Some((RecordKind::ApprovedChange, 0, false)));
    let polled = (copy != CopyOfDropped::NotPolled).then(|| poll_record(&mut node.core).unwrap());
    let confirm = |core: &mut Core<'_>, status: Status| {
        let polled = polled.as_ref().unwrap();
        assert_eq!(polled.kind, RecordKind::GroupCopy);
        core.confirm_store(polled.store_id, status.value(), 0).unwrap();
    };
    if copy == CopyOfDropped::FailedBefore {
        confirm(&mut node.core, Status::StorageFailed);
    }
    give(&mut node.core, &anyone(), message).unwrap();
    let saved = storage.copy.take();
    storage.store_all(node);
    // The deletions do not wait for the copy.
    assert!(!storage.has(RecordKind::ApprovedChange), "{copy:?}");
    match copy {
        CopyOfDropped::FailedAfter => confirm(&mut node.core, Status::StorageFailed),
        CopyOfDropped::SavedAfter => confirm(&mut node.core, Status::Ok),
        CopyOfDropped::FailedBefore | CopyOfDropped::NotPolled => {}
    }
    storage.store_all(node);
    node.core.handle_timeout(RETRY).unwrap();
    assert!(storage.store_all(node).is_empty(), "{copy:?}");
    // One not asked for yet still is while the record of what ends it is written.
    assert!(storage.copy.is_none() || copy == CopyOfDropped::NotPolled, "{copy:?}: no other copy is given");
    storage.copy = saved;
}

#[test]
fn an_update_made_on_the_host_ends_what_was_approved_on_a_member_with_a_copy_whatever_becomes_of_that() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for copy_of_dropped in COPIES_OF_DROPPED {
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, copy) = devices_with_copy(&mut memories, &keys);
        let before = storages[FIRST].kept();
        let length = u64::try_from(copy.len()).unwrap();
        nodes[FIRST].core.take_group_copy(START, length, 0, &copy, keys.next(0)).unwrap();
        storages[FIRST].store_all(&mut nodes[FIRST]);
        assert_ne!(storages[FIRST].kept(), before);
        update(&mut nodes[HOST], &keys, 0);
        storages[HOST].store_all(&mut nodes[HOST]);
        let message = made_update(&mut nodes[HOST].core);
        // The group owner had begun another one here.
        let act = |core: &mut Core<'_>| core.update_owner_key(START, keys.next(0), keys.next(2)).unwrap();
        end_approved((&mut nodes[FIRST], &mut storages[FIRST]), &keys, &act, copy_of_dropped, &message);
        let state = nodes[FIRST].core.state();
        assert_eq!((state.role, state.epoch), (Role::Member, NEXT_EPOCH));
        assert_eq!(storages[FIRST].kept(), before, "{copy_of_dropped:?}");
    }
}

#[test]
fn the_group_closure_ends_what_was_approved_on_the_host_also_after_a_restart() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let approve_draft = |core: &mut Core<'_>| {
        core.draft_begin().unwrap();
        core.approve_draft(START, &keys.owner_of(core)).unwrap();
    };
    let approve_update = |core: &mut Core<'_>| core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    let approvals: [&dyn Fn(&mut Core<'_>); 2] = [&approve_draft, &approve_update];
    for (act, copy) in approvals.into_iter().flat_map(|act| COPIES_OF_DROPPED.map(|copy| (act, copy))) {
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
        host.core.sign_group_closure(keys.next(0)).unwrap();
        keys.answer(&mut host.core);
        let closure = poll_message(&mut host.core).unwrap().bytes;
        let before = storage.clone();
        end_approved((host, storage), &keys, act, copy, &closure);
        assert_eq!(host.core.state().role, Role::HostAfterClosure);
        let added: Vec<_> = storage.kept().into_iter().filter(|record| !before.kept().contains(record)).collect();
        assert_eq!(added, [(RecordKind::GroupClosure, 0)]);

        // The power is lost with the group closure written and what was approved not deleted yet.
        let mut approving_memory = Memory::new(&config, 0);
        let mut approving_storage = before.clone();
        let mut approving = approving_storage.start(&mut approving_memory, config);
        approving_storage.store_all(&mut approving);
        act(&mut approving.core);
        keys.answer(&mut approving.core);
        approving_storage.store_next(&mut approving.core).unwrap();
        assert!(approving_storage.has(RecordKind::ApprovedChange));
        approving_storage.put(RecordKind::GroupClosure, 0, storage.bytes_of(RecordKind::GroupClosure, 0));
        approving_storage.copy = None;
        let mut restarted_memory = Memory::new(&config, 0);
        let mut restarted = approving_storage.start(&mut restarted_memory, config);
        approving_storage.store_all(&mut restarted);
        assert_eq!(restarted.core.state().role, Role::HostAfterClosure);
        assert_eq!(restarted.core.state().epoch, TEST_EPOCH);
        assert!(approving_storage.copy.is_none(), "no copy of it is given again");
        assert_eq!(approving_storage.kept(), storage.kept());
    }
}
