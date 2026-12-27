// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the group owner's work on the host: the creation of a group (format 11.2), the approval
//! of a group state (format 11.3) and what they leave after a failed record, a cancelled signature
//! or a loss of power at any record.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits};
use super::events::{EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_READY, EVENT_KIND_SESSION_STARTED};
use super::names::{KeyLocation, RecordKind, Role, Rule};
use super::session::{SIGNING_KEY_OWNER, SIGNING_KEY_RECOVERY};
use super::unit_manage_support::*;
use super::unit_pipes_support::Node;
use super::unit_session_support::START;
use super::unit_support::*;
use crate::codec::{FIRST_EPOCH, FIRST_GROUP_STATE_NUMBER, FullGroupState, GroupCopy, MessageKind, Reader};
use crate::status::Status;

/// A time after [`START`].
const LATER_TIME: u64 = START + 10;
/// The records of a host without a group state that created its group.
const CREATED: [(RecordKind, u32); 4] = [
    (RecordKind::DeviceKey, 0),
    (RecordKind::BootCountAndSeed, 0),
    (RecordKind::Group, 0),
    (RecordKind::RecoveryKeyProof, 0),
];
/// The records of a host of its first group state.
const HOSTING: [(RecordKind, u32); 7] = [
    (RecordKind::DeviceKey, 0),
    (RecordKind::BootCountAndSeed, 0),
    (RecordKind::Group, 0),
    (RecordKind::FullGroupState, 0),
    (RecordKind::GroupStateCertificate, 0),
    (RecordKind::HostedGroup, 0),
    (RecordKind::RecoveryKeyProof, 0),
];
/// The records of a device outside any group.
const OUTSIDE: [(RecordKind, u32); 2] = [(RecordKind::DeviceKey, 0), (RecordKind::BootCountAndSeed, 0)];

/// The suite of the tests as the interface gives it.
fn suite_value() -> u32 {
    u32::from(first_suite().value())
}

#[test]
fn a_device_creates_a_group_and_is_the_host_without_a_group_state_once_its_records_are_written() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    let core = &mut node.core;
    core.create_group(suite_value(), keys.public(0), keys.public(1)).unwrap();
    assert_eq!(core.create_group(suite_value(), keys.public(0), keys.public(1)), Err(Status::WrongState));
    assert!(poll_record(core).is_none(), "nothing is written before the proof is signed");
    assert_eq!(keys.answer(core), [(MessageKind::RecoveryKeyProof, SIGNING_KEY_RECOVERY)]);
    let proof = storage.store_next(core);
    assert_eq!(proof, Some((RecordKind::RecoveryKeyProof, 0, false)));
    assert_eq!(core.state().role, Role::Outside);
    assert_eq!(storage.store_all(&mut node), [(RecordKind::Group, 0, false)]);
    let state = node.core.state();
    assert_eq!((state.role, state.epoch, state.group_state_number), (Role::HostWithoutGroupState, FIRST_EPOCH, 0));
    assert_eq!(state.cipher_suite, Some(first_suite()));
    assert!(node.event_kinds().is_empty());
    // It holds no session and takes nothing.
    assert_eq!(node.core.start_session(LATER_TIME), Err(Status::WrongState));
    assert_eq!(node.core.create_group(suite_value(), keys.public(0), keys.public(1)), Err(Status::WrongState));
    assert_eq!(node.core.update_owner_key(LATER_TIME, keys.public(1), keys.public(2)), Err(Status::WrongState));
    assert_eq!(storage.kept(), CREATED);
}

#[test]
fn a_group_is_not_created_with_other_arguments_or_on_a_device_that_never_hosts() {
    let keys = OwnerKeys::new();
    let create = |config: Config, suite: u32, owner: &[u8], next: &[u8]| {
        let mut memory = Memory::new(&config, 0);
        let (mut node, _) = new_device(&mut memory, config, 0);
        node.core.create_group(suite, owner, next)
    };
    let (owner, next) = (keys.public(0), keys.public(1));
    let (_, short) = owner.split_last().unwrap();
    let config = managing_config();
    assert_eq!(create(config, suite_value(), short, next), Err(Status::InvalidArgument));
    assert_eq!(create(config, suite_value(), owner, short), Err(Status::InvalidArgument));
    assert_eq!(create(config, UNKNOWN_SUITE, owner, next), Err(Status::UnsupportedCipherSuite));
    let never_hosts = config_with(Limits { max_hosted_members: 0, ..managing_limits() }, KeyLocation::InLibrary);
    assert_eq!(create(never_hosts, suite_value(), owner, next), Err(Status::Capacity));
    // Without a device key.
    let mut memory = Memory::new(&config, 0);
    assert_eq!(memory.core(config).create_group(suite_value(), owner, next), Err(Status::WrongState));
}

#[test]
fn a_group_is_not_created_with_its_confirming_key_as_the_recovery_key() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    let before = node.core.state();
    let core = &mut node.core;
    assert_eq!(core.create_group(suite_value(), keys.public(0), keys.public(0)), Err(Status::InvalidArgument));
    assert_eq!(core.last_error().map(|record| record.rule), Some(Rule::RecoveryKey));
    assert!(core.poll_signature_request().unwrap().is_none());
    assert_eq!(core.state(), before);
    assert!(storage.store_all(&mut node).is_empty());
    // The device creates its group with another recovery key then.
    create(&mut node, &keys);
    storage.store_all(&mut node);
    assert_eq!(storage.kept(), CREATED);
}

/// A value of no cipher suite.
const UNKNOWN_SUITE: u32 = 0xFFFF;

#[test]
fn a_creation_whose_signature_is_cancelled_or_wrong_leaves_the_device_outside_any_group() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    let core = &mut node.core;
    core.create_group(suite_value(), keys.public(0), keys.public(1)).unwrap();
    let request = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    assert_eq!(request.public_key, keys.public(1));
    // Signed with another key: the request stays open.
    let wrong = keys.sign(keys.public(0), &content);
    assert_eq!(core.supply_signature(id, &wrong), Err(Status::InvalidArgument));
    assert_eq!(core.last_error().map(|record| record.rule), Some(Rule::Signature));
    core.cancel_signature_request(id).unwrap();
    assert_eq!(core.supply_signature(id, &wrong), Err(Status::InvalidArgument));
    assert!(storage.store_all(&mut node).is_empty());
    assert_eq!(node.core.state().role, Role::Outside);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    assert_eq!(storage.kept(), CREATED);
}

#[test]
fn a_loss_of_power_leaves_a_group_created_or_none() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (_, storage) = new_device(&mut memory, config, 0);
    let outside = (Role::Outside, 0, 0, OUTSIDE.to_vec());
    let created = (Role::HostWithoutGroupState, FIRST_EPOCH, 0, CREATED.to_vec());
    let create = |node: &mut Node<'_>| {
        node.core.create_group(suite_value(), keys.public(0), keys.public(1)).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &storage, &create);
    write_every_part_of_every_set(&config, &keys, &storage, &create, &reached);
    // The proof, then the Group, which makes the group.
    assert_eq!(reached, [outside.clone(), outside, created.clone(), created]);
}

#[test]
fn the_first_group_state_is_hosted_once_its_copy_is_saved() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    node.core.approve_draft(LATER_TIME, &keys.owner_of(&node.core)).unwrap();
    assert_eq!(node.core.approve_draft(LATER_TIME, &keys.owner_of(&node.core)), Err(Status::WrongState));
    assert_eq!(node.core.draft_begin(), Err(Status::WrongState));
    assert_eq!(node.core.sign_group_closure(keys.public(1)), Err(Status::WrongState));
    // The first approval of an epoch: the confirming key confirms the owner key, which then signs.
    assert_eq!(keys.answer(&mut node.core), [CONFIRMATION_SIGNED, (MessageKind::GroupState, SIGNING_KEY_OWNER)]);
    let mut order = Vec::new();
    for _ in 0..3 {
        assert_eq!(node.core.state().role, Role::HostWithoutGroupState);
        assert!(node.event_kinds().is_empty());
        order.push(storage.store_next(&mut node.core).unwrap());
    }
    let written = |kind| (kind, 0, false);
    assert_eq!(order, [RecordKind::ApprovedChange, RecordKind::GroupCopy, RecordKind::FullGroupState].map(written));
    let state = node.core.state();
    assert_eq!((state.role, state.group_state_number), (Role::Host, FIRST_GROUP_STATE_NUMBER));
    storage.store_all(&mut node);
    assert_eq!(node.event_kinds(), [EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_SESSION_STARTED, EVENT_KIND_READY]);
    assert_eq!(storage.kept(), HOSTING);
    // The copy holds the group state and the proof the core keeps.
    let copy = storage.copy.clone().unwrap();
    let copy = <GroupCopy<'_> as crate::codec::Element<'_>>::read(&mut Reader::new(&copy), first_suite()).unwrap();
    let group = copy.full_group_state.group_state.group();
    assert_eq!((group.confirming_key, group.epoch), (keys.public(0), FIRST_EPOCH));
    assert_eq!(copy.recovery_key_proof.group, group);
    check_first_state(&copy.full_group_state);
}

/// Checks that `full` is the group state of [`draft_first`].
fn check_first_state(full: &FullGroupState<'_>) {
    assert_eq!(full.group_state.group_state_number, FIRST_GROUP_STATE_NUMBER);
    assert_eq!(full.group_state.max_session_lifetime, NEW_LIFETIME);
    assert_eq!((full.group_state.host, full.group_state.line_count), (0, 1));
    assert_eq!(full.display_names.group_name.name.0, NEW_GROUP_NAME);
    let names: Vec<_> = full.display_names.member_names.iter().map(|name| name.unwrap().name.0).collect();
    assert_eq!(names, [OWN_NAME]);
}

#[test]
fn a_loss_of_power_at_any_record_of_the_first_group_state_leaves_it_approved_or_not() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    let created = (Role::HostWithoutGroupState, FIRST_EPOCH, 0, CREATED.to_vec());
    let hosting = (Role::Host, FIRST_EPOCH, FIRST_GROUP_STATE_NUMBER, HOSTING.to_vec());
    let approve = |node: &mut Node<'_>| approve_first(node, &keys);
    let reached = lose_power_at_every_record(&config, &keys, &storage, &approve);
    write_every_part_of_every_set(&config, &keys, &storage, &approve, &reached);
    // From the record of what was approved on, the group state is taken.
    let (before, after) = reached.split_at(1);
    assert!(before.iter().all(|held| *held == created));
    assert!(after.len() > HOSTING.len() && after.iter().all(|held| *held == hosting));
}

#[test]
fn a_record_that_fails_undoes_the_approval_or_is_written_again_at_a_later_time() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    let reached = fail_every_record(&config, &keys, &storage, &|node| approve_first(node, &keys));
    let undone = (Role::HostWithoutGroupState, FIRST_EPOCH, 0, CREATED.to_vec());
    let hosting = (Role::Host, FIRST_EPOCH, FIRST_GROUP_STATE_NUMBER, HOSTING.to_vec());
    // The host issues the certificate again only when it is asked to (`cpb_core_certify_group_state`).
    let mut uncertified = hosting.clone();
    uncertified.3.retain(|(kind, _)| *kind != RecordKind::GroupStateCertificate);
    let expected = [
        (RecordKind::ApprovedChange, &undone),
        (RecordKind::GroupCopy, &hosting),
        (RecordKind::FullGroupState, &hosting),
        (RecordKind::BootCountAndSeed, &hosting),
        (RecordKind::GroupStateCertificate, &uncertified),
        (RecordKind::HostedGroup, &hosting),
        (RecordKind::ApprovedChange, &hosting),
    ];
    assert_eq!(reached.iter().map(|(kind, held)| (*kind, held)).collect::<Vec<_>>(), expected);
}

#[test]
fn a_session_begun_has_a_deletion_that_failed_tried_again() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    keys.answer(&mut node.core);
    storage.fail_deletion_of(&mut node, RecordKind::ApprovedChange);
    storage.store_all(&mut node);
    assert_eq!(node.core.state().role, Role::Host);
    assert!(storage.has(RecordKind::ApprovedChange));
    node.core.start_session(START).unwrap();
    storage.store_all(&mut node);
    assert!(!storage.has(RecordKind::ApprovedChange));
}

#[test]
fn an_approval_waits_for_the_record_of_the_random_seed_of_this_start() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    // A host without a group state, which has no session, then the host of its first group state.
    for role in [Role::HostWithoutGroupState, Role::Host] {
        let mut memory = Memory::new(&config, u8::MAX);
        let mut node = storage.start(&mut memory, config);
        assert_eq!(node.core.state().role, role);
        if role == Role::Host {
            node.core.draft_begin().unwrap();
        } else {
            draft_first(&mut node.core);
        }
        let owner = keys.owner_of(&node.core);
        assert_eq!(node.core.approve_draft(START, &owner), Err(Status::SeedNotStored), "{role:?}");
        assert!(node.core.poll_signature_request().unwrap().is_none(), "{role:?}");
        // A record of the seed that fails leaves nothing begun either: the next call asks for it again.
        if role == Role::HostWithoutGroupState {
            assert_eq!(Storage::fail_next(&mut node.core), Some(RecordKind::BootCountAndSeed));
            assert!(poll_record(&mut node.core).is_none());
            assert_eq!(node.core.approve_draft(START, &owner), Err(Status::SeedNotStored));
        }
        let seed = storage.store_next(&mut node.core).map(|written| written.0);
        assert_eq!(seed, Some(RecordKind::BootCountAndSeed), "{role:?}");
        assert!(node.core.poll_signature_request().unwrap().is_none(), "{role:?}");
        // The same draft is approved once the record is confirmed.
        node.core.approve_draft(START, &owner).unwrap();
        assert!(!keys.answer(&mut node.core).is_empty(), "{role:?}");
        storage.store_all(&mut node);
        assert_eq!(node.core.state().role, Role::Host, "{role:?}");
    }
}

#[test]
fn an_approval_that_is_undone_leaves_the_draft_to_be_approved_again() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    // The signature does not come.
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    let id = node.core.poll_signature_request().unwrap().unwrap().request_id;
    node.core.cancel_signature_request(id).unwrap();
    // What was approved could not be written.
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    keys.answer(&mut node.core);
    assert_eq!(Storage::fail_next(&mut node.core), Some(RecordKind::ApprovedChange));
    assert!(storage.store_all(&mut node).is_empty());
    assert_eq!(node.core.draft_find_member(node.device().as_bytes()), Ok(0));
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    keys.answer(&mut node.core);
    storage.store_all(&mut node);
    assert_eq!(node.core.state().role, Role::Host);
}
