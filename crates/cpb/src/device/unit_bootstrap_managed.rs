// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of bootstrapping beside what the group owner does on the devices (format 8.5, 11): a
//! bootstrapped device is admitted with a draft, follows the group into another epoch and becomes the
//! host by a group copy, and a new device creates a group while it is bootstrapped.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::bootstrap_codes::CodeCloseReason;
use super::config::{Config, Limits};
use super::events::{EVENT_KIND_BOOTSTRAPPED, EVENT_KIND_HOST_LOST, Event};
use super::names::{GroupStateSource, KeyLocation, RecordKind, Role, Rule, StoreOperation};
use super::short_code_records::MAX_SHORT_CODE_DIGITS;
use super::unit_bootstrap_support::{
    HOST, HOST_LINE, NEW, OTHER, TEST_CODES, TEST_REQUESTS, closed_codes, deliver_all, issue, issue_own, sent, start,
};
use super::unit_group_support::key_pair_from;
use super::unit_manage_support::*;
use super::unit_pipes_support::{Node, fill_events, memories};
use super::unit_session_support::{START, external_core};
use super::unit_support::{Memory, config_with, first_suite, poll_record};
use super::unit_take_copy::{copy_of, epochs_reported, give_copy};
use crate::codec::{FIRST_EPOCH, FIRST_GROUP_STATE_NUMBER, LineIndex, MIN_PBKDF_ITERATIONS, MessageKind, Number};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The devices of a test: a host and two new devices.
const DEVICES: usize = 3;
/// The devices of a test with one new device.
const PAIR: usize = 2;
/// The epoch after the first.
const NEXT_EPOCH: u16 = FIRST_EPOCH + 1;
/// The epoch after that one.
const THIRD_EPOCH: u16 = NEXT_EPOCH + 1;
/// The group state number after the first.
const NEXT_STATE_NUMBER: Number = FIRST_GROUP_STATE_NUMBER.plus(1);
/// The line of the first device admitted.
const NEW_LINE: LineIndex = LineIndex::of(HOST_LINE.get() + 1);
/// The line of the second one.
const OTHER_LINE: LineIndex = LineIndex::of(NEW_LINE.get() + 1);
/// The display name the group owner gives a device.
const GIVEN_NAME: &[u8] = b"lamp";
/// How long the codes of new devices stay open, in seconds.
const VALID_SECONDS: u32 = 600;
/// The exchange of the first code of a host.
const FIRST_EXCHANGE: usize = 0;
/// The parts a group copy is given in.
const COPY_PART: usize = 512;
/// The index of the record with the number of the group state shown.
const ONLY_INDEX: u32 = 0;
/// The bytes from which the device key outside the library is made.
const EXTERNAL_KEY_BYTES: u8 = 0x31;
/// The owner key updates of a test that makes more than one.
const UPDATES: usize = 2;
/// More rounds of messages than any test needs.
const MOST_ROUNDS: usize = 64;
/// Bytes of a transfer.
const DATA: &[u8] = b"on";
/// The longest length of the transfer.
const DATA_LENGTH: u32 = 2;
/// The application protocol of the transfer.
const PROTOCOL: u16 = 1;
/// The number of its first packet.
const FIRST_PACKET: Number = Number::FIRST;

/// The configuration of a device on which the group owner manages the group and which bootstraps.
pub(super) fn config() -> Config {
    let limits =
        Limits { max_bootstrapping_codes: TEST_CODES, max_admission_requests: TEST_REQUESTS, ..managing_limits() };
    config_with(limits, KeyLocation::InLibrary)
}

/// Passes messages and writes records until every device is quiet; the checks of the messages discarded.
fn settle(nodes: &mut [Node<'_>], storages: &mut [Storage]) -> Vec<(usize, Rule)> {
    let mut discarded = Vec::new();
    for _ in 0..MOST_ROUNDS {
        for (node, storage) in nodes.iter_mut().zip(storages.iter_mut()) {
            storage.store_all(node);
        }
        let messages = sent(nodes);
        if messages.is_empty() {
            return discarded;
        }
        discarded.extend(deliver_all(nodes, &messages));
    }
    panic!("messages without end");
}

/// A host that created its group and holds its first group state, alone in it, and new devices.
pub(super) fn created_group<'m>(memories: &'m mut [Memory], keys: &OwnerKeys) -> (Vec<Node<'m>>, Vec<Storage>) {
    let devices = memories.iter_mut().enumerate();
    let (mut nodes, mut storages): (Vec<_>, Vec<_>) =
        devices.map(|(position, memory)| new_device(memory, config(), position)).unzip();
    create(&mut nodes[HOST], keys);
    storages[HOST].store_all(&mut nodes[HOST]);
    draft_first(&mut nodes[HOST].core);
    approve_drafted(&mut nodes[HOST], &mut storages[HOST], keys);
    assert_eq!(nodes[HOST].core.state().role, Role::Host);
    (nodes, storages)
}

/// Bootstraps node `new` with a code of the host.
fn bootstrap(nodes: &mut [Node<'_>], storages: &mut [Storage], new: usize) {
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[new], &code);
    settle(nodes, storages);
    assert!(nodes[new].core.is_bootstrapped());
}

/// The code number of the admission request of node `new` at the host.
pub(super) fn request_number(nodes: &[Node<'_>], new: usize) -> Vec<u8> {
    let device = nodes[new].device();
    let request = (0..TEST_REQUESTS)
        .filter_map(|position| nodes[HOST].core.admission_request(position).ok())
        .find(|request| request.device == device);
    request.unwrap().code_number.to_vec()
}

/// Admits node `new` at the host with a draft of the group state held.
fn admit(nodes: &mut [Node<'_>], storages: &mut [Storage], keys: &OwnerKeys, new: usize) -> LineIndex {
    let number = request_number(nodes, new);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    let line = host.core.draft_add_member(Some(&number), GIVEN_NAME).unwrap();
    host.core.draft_set_permissions(line.get(), HOST_LINE.get(), 1, true).unwrap();
    approve_drafted(host, &mut storages[HOST], keys);
    line
}

/// The role, the epoch and the group state number of `node`.
pub(super) fn stands(node: &Node<'_>) -> (Role, u16, Option<Number>) {
    let state = node.core.state();
    (state.role, state.epoch, state.group_state_number)
}

#[test]
fn the_group_owner_admits_a_bootstrapped_device_with_a_draft() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, FIRST_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    let line = admit(&mut nodes, &mut storages, &keys, NEW);
    assert_eq!(line, NEW_LINE);
    // The request ends with the group state that names the device (format 8.5).
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    assert!(!storages[HOST].has(RecordKind::AdmissionRequest));
    settle(&mut nodes, &mut storages);
    assert_eq!(stands(&nodes[NEW]), (Role::Member, FIRST_EPOCH, Some(NEXT_STATE_NUMBER)));
    assert!(nodes[NEW].core.state().ready);
    assert!(!storages[NEW].has(RecordKind::ShownGroupState));
    // Both send to each other now.
    for (from, to) in [(HOST, NEW), (NEW, HOST)] {
        let device = nodes[to].device();
        nodes[to].core.set_receive_limit(PROTOCOL, DATA_LENGTH).unwrap();
        let transfer = nodes[from].core.open_transfer(START, device.as_bytes(), DATA_LENGTH, PROTOCOL).unwrap();
        nodes[from].core.send_data(START, device.as_bytes(), transfer, FIRST_PACKET, true, DATA).unwrap();
        settle(&mut nodes, &mut storages);
        assert!(nodes[to].payloads.iter().any(|payload| payload == DATA), "{from} to {to}");
    }
}

#[test]
fn a_device_admitted_announces_its_session_to_the_group_with_a_signature_of_its_own() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    for (new, line) in [(NEW, NEW_LINE), (OTHER, OTHER_LINE)] {
        bootstrap(&mut nodes, &mut storages, new);
        assert_eq!(admit(&mut nodes, &mut storages, &keys, new), line);
        // The host takes the announcement beside the new line: its signature covers the Group.
        let discarded = settle(&mut nodes, &mut storages);
        assert!(discarded.iter().all(|(node, rule)| *node != HOST && *rule != Rule::Signature), "{discarded:?}");
        assert_eq!(stands(&nodes[new]).0, Role::Member);
        assert!(nodes[new].core.own_announcement_is_signed());
    }
}

#[test]
fn a_draft_takes_only_a_device_whose_request_the_host_holds_and_only_once() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let number = request_number(&nodes, NEW);
    let core = &mut nodes[HOST].core;
    core.draft_begin().unwrap();
    let unknown: Vec<u8> = number.iter().map(|byte| !byte).collect();
    assert_eq!(core.draft_add_member(Some(&unknown), GIVEN_NAME), Err(Status::InvalidArgument));
    assert_eq!(core.draft_add_member(Some(&number), GIVEN_NAME), Ok(NEW_LINE));
    assert_eq!(core.draft_add_member(Some(&number), GIVEN_NAME), Err(Status::InvalidArgument));
    // A device refused is added to no draft.
    core.drop_admission_request(&number).unwrap();
    core.draft_begin().unwrap();
    assert_eq!(core.draft_add_member(Some(&number), GIVEN_NAME), Err(Status::InvalidArgument));
}

#[test]
fn a_device_refused_is_in_no_group_state_made_of_the_draft_that_added_it() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    bootstrap(&mut nodes, &mut storages, OTHER);
    let (refused, admitted) = (nodes[NEW].device(), nodes[OTHER].device());
    let numbers = [NEW, OTHER].map(|node| request_number(&nodes, node));
    let core = &mut nodes[HOST].core;
    core.draft_begin().unwrap();
    for (number, line) in numbers.iter().zip([NEW_LINE, OTHER_LINE]) {
        assert_eq!(core.draft_add_member(Some(number), GIVEN_NAME), Ok(line));
    }
    core.draft_set_permissions(NEW_LINE.get(), HOST_LINE.get(), OTHER_LINE.get() + 1, true).unwrap();
    core.draft_set_permissions(OTHER_LINE.get(), HOST_LINE.get(), OTHER_LINE.get() + 1, true).unwrap();
    core.drop_admission_request(&numbers[0]).unwrap();
    assert_eq!(core.draft_find_member(refused.as_bytes()), Err(Status::InvalidArgument));
    assert_eq!(core.draft_find_member(admitted.as_bytes()), Ok(NEW_LINE));
    approve_drafted(&mut nodes[HOST], &mut storages[HOST], &keys);
    let full = nodes[HOST].core.hosted_full_group_state().unwrap().unwrap();
    let lines: Vec<_> = full.lines.iter().map(Result::unwrap).collect();
    let keys_named: Vec<&[u8]> = lines.iter().map(|line| line.member_key).collect();
    assert_eq!(keys_named, [&nodes[HOST].public[..], &nodes[OTHER].public]);
    // The permission to the device refused went with its line.
    let receivers: Vec<LineIndex> = lines[usize::from(NEW_LINE)].permissions.indexes().collect();
    assert_eq!(receivers, [HOST_LINE]);
    settle(&mut nodes, &mut storages);
    assert_eq!([NEW, OTHER].map(|node| nodes[node].core.state().role), [Role::NewDevice, Role::Member]);
}

/// A host with one device bootstrapped, whose approval of the group state that adds it waits for the
/// signature; the code number of the request.
fn approval_that_adds<'m>(memories: &'m mut [Memory], keys: &OwnerKeys) -> (Vec<Node<'m>>, Vec<Storage>, Vec<u8>) {
    let (mut nodes, mut storages) = created_group(memories, keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let number = request_number(&nodes, NEW);
    let core = &mut nodes[HOST].core;
    core.draft_begin().unwrap();
    core.draft_add_member(Some(&number), GIVEN_NAME).unwrap();
    core.approve_draft(START, &keys.owner_of(core)).unwrap();
    (nodes, storages, number)
}

/// The refusal of the device with the request `number` gives `CPB_STATUS_WRONG_STATE` and changes nothing.
fn assert_not_refused(host: &mut Node<'_>, number: &[u8]) {
    let device = host.core.admission_request(0).unwrap().device;
    let has_session = host.core.peer_slot(device.as_bytes()).is_some();
    assert_eq!(host.core.drop_admission_request(number), Err(Status::WrongState));
    assert_eq!(host.core.admission_request(0).unwrap().code_number, number);
    assert_eq!(host.core.peer_slot(device.as_bytes()).is_some(), has_session);
}

#[test]
fn a_device_is_not_refused_between_the_approval_that_adds_it_and_its_group_state() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let mut again = Memory::new(&config(), 0);
    let (mut nodes, mut storages, number) = approval_that_adds(&mut memories, &keys);
    // The approval waits for the signature, for the record of what was approved and for the group copy.
    assert_not_refused(&mut nodes[HOST], &number);
    assert_eq!(keys.answer(&mut nodes[HOST].core).len(), 1);
    assert_not_refused(&mut nodes[HOST], &number);
    assert!(storages[HOST].store_next(&mut nodes[HOST].core).is_some());
    assert_not_refused(&mut nodes[HOST], &number);
    // The same after a restart, where the draft is lost.
    let mut restarted = storages[HOST].start(&mut again, config());
    assert_not_refused(&mut restarted, &number);
    settle(&mut nodes, &mut storages);
    assert_eq!(nodes[NEW].core.state().role, Role::Member);
}

#[test]
fn an_approval_refused_before_the_random_seed_is_stored_leaves_the_draft_and_the_request() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let mut again = Memory::new(&config(), 0);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let number = request_number(&nodes, NEW);
    // The seed of the next startup is not stored yet, so the names get no salts.
    let mut host = storages[HOST].start(&mut again, config());
    host.core.draft_begin().unwrap();
    host.core.draft_add_member(Some(&number), GIVEN_NAME).unwrap();
    let owner = keys.owner_of(&host.core);
    assert_eq!(host.core.approve_draft(START, &owner), Err(Status::SeedNotStored));
    assert!(host.core.poll_signature_request().unwrap().is_none());
    // Nothing is being approved: the group owner may still refuse the device, and the draft has its line.
    assert_eq!(host.core.draft_find_member(nodes[NEW].device().as_bytes()), Ok(NEW_LINE));
    storages[HOST].store_all(&mut host);
    host.core.approve_draft(START, &owner).unwrap();
    assert_not_refused(&mut host, &number);
    assert_eq!(keys.answer(&mut host.core).len(), 1);
    storages[HOST].store_all(&mut host);
    assert_eq!(host.core.group.unwrap().line_count, NEW_LINE.get() + 1);
}

#[test]
fn a_device_is_refused_after_the_signature_of_the_approval_that_adds_it_is_cancelled() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages, number) = approval_that_adds(&mut memories, &keys);
    let (device, own) = (nodes[NEW].device(), nodes[HOST].device());
    let core = &mut nodes[HOST].core;
    let asked = core.poll_signature_request().unwrap().unwrap().request_id;
    core.cancel_signature_request(asked).unwrap();
    core.drop_admission_request(&number).unwrap();
    assert_eq!(core.draft_find_member(device.as_bytes()), Err(Status::InvalidArgument));
    assert_eq!(core.draft_find_member(own.as_bytes()), Ok(HOST_LINE));
    approve_drafted(&mut nodes[HOST], &mut storages[HOST], &keys);
    assert_eq!(nodes[HOST].core.group.unwrap().line_count, NEW_LINE.get());
}

#[test]
fn a_device_refused_while_the_owner_key_is_updated_leaves_the_draft() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let (device, number) = (nodes[NEW].device(), request_number(&nodes, NEW));
    let core = &mut nodes[HOST].core;
    core.draft_begin().unwrap();
    core.draft_add_member(Some(&number), GIVEN_NAME).unwrap();
    core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    core.drop_admission_request(&number).unwrap();
    let asked = core.poll_signature_request().unwrap().unwrap().request_id;
    core.cancel_signature_request(asked).unwrap();
    assert_eq!(core.draft_find_member(device.as_bytes()), Err(Status::InvalidArgument));
}

#[test]
fn a_new_device_in_the_place_of_a_member_removed_has_none_of_its_permissions() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES + 1);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    for new in [NEW, OTHER] {
        bootstrap(&mut nodes, &mut storages, new);
        admit(&mut nodes, &mut storages, &keys, new);
        settle(&mut nodes, &mut storages);
    }
    bootstrap(&mut nodes, &mut storages, DEVICES);
    let (removed, number) = (nodes[OTHER].device(), request_number(&nodes, DEVICES));
    let core = &mut nodes[HOST].core;
    core.draft_begin().unwrap();
    // The last line may send to every other, and every other to it.
    core.draft_set_permissions(OTHER_LINE.get(), HOST_LINE.get(), OTHER_LINE.get(), true).unwrap();
    core.draft_set_permissions(NEW_LINE.get(), OTHER_LINE.get(), 1, true).unwrap();
    core.draft_remove_member(removed.as_bytes()).unwrap();
    assert_eq!(core.draft_add_member(Some(&number), GIVEN_NAME), Ok(OTHER_LINE));
    approve_drafted(&mut nodes[HOST], &mut storages[HOST], &keys);
    let full = nodes[HOST].core.hosted_full_group_state().unwrap().unwrap();
    let receivers: Vec<Vec<LineIndex>> =
        full.lines.iter().map(|line| line.unwrap().permissions.indexes().collect()).collect();
    assert_eq!(receivers, [vec![], vec![HOST_LINE], vec![]]);
}

#[test]
fn a_device_not_admitted_yet_keeps_its_request_and_its_session() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    bootstrap(&mut nodes, &mut storages, OTHER);
    let device = nodes[OTHER].device();
    admit(&mut nodes, &mut storages, &keys, NEW);
    assert!(nodes[HOST].core.peer_slot(device.as_bytes()).is_some());
    let named_from = |nodes: &[Node<'_>], node: usize| {
        let slot = nodes[HOST].core.peer_slot(nodes[node].device().as_bytes()).unwrap();
        let peer = nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap();
        (peer.unnamed_from, peer.update_owed)
    };
    // The host owes the device the group state that names it from the one it was shown.
    assert_eq!(named_from(&nodes, NEW), (Some(FIRST_GROUP_STATE_NUMBER), Some(FIRST_GROUP_STATE_NUMBER)));
    let lines = |nodes: &[Node<'_>]| {
        let slot = nodes[HOST].core.peer_slot(device.as_bytes()).unwrap();
        let peer = nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap();
        (peer.lines_sent, peer.lines_owed)
    };
    // The host gives each device its line anew in the group state it took (format 9.13).
    assert_eq!(lines(&nodes), (0, 1));
    settle(&mut nodes, &mut storages);
    assert_eq!(lines(&nodes), (1, 0));
    assert_eq!(nodes[NEW].core.state().role, Role::Member);
    assert_eq!(nodes[OTHER].core.state().role, Role::NewDevice);
    assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device, device);
    assert_eq!(admit(&mut nodes, &mut storages, &keys, OTHER), OTHER_LINE);
    // One that is a group member already takes the certificate, and asks for the group state itself.
    assert_eq!(named_from(&nodes, NEW), (None, None));
    settle(&mut nodes, &mut storages);
    assert!(nodes.iter().all(|node| node.core.state().ready));
    assert_eq!(nodes[OTHER].core.state().role, Role::Member);
}

#[test]
fn a_group_state_that_names_a_device_ends_its_exchange_with_another_code() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    // The device begins with one code, up to its signed announcement, and is bootstrapped with another.
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let late = (0..MOST_ROUNDS).find_map(|_| {
        let messages = sent(&mut nodes);
        let of_kind = |message: &&super::unit_pipes_support::Passed| {
            super::unit_bootstrap_support::kind_of(&message.bytes) == MessageKind::BootstrapDeviceAnnouncement
        };
        let found = messages.iter().find(of_kind).cloned();
        if found.is_none() {
            deliver_all(&mut nodes, &messages);
        }
        found
    });
    let late = late.unwrap();
    bootstrap(&mut nodes, &mut storages, NEW);
    assert!(nodes[HOST].core.exchange(FIRST_EXCHANGE).is_some());
    admit(&mut nodes, &mut storages, &keys, NEW);
    assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    assert_eq!(deliver_all(&mut nodes, &[late]), [(HOST, Rule::BootstrappingCode)]);
    settle(&mut nodes, &mut storages);
    assert!(!nodes[HOST].events.iter().any(|event| matches!(event, Event::AdmissionRequestHeld { .. })));
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    assert_eq!(nodes[NEW].core.state().role, Role::Member);
}

#[test]
fn a_bootstrapped_device_waits_as_a_new_device_through_an_owner_key_update() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    nodes[NEW].events.clear();
    update(&mut nodes[HOST], &keys, 0);
    settle(&mut nodes, &mut storages);
    // Both go on in the next epoch, and the host still holds the request.
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    let changed = |event: &Event| matches!(event, Event::EpochChanged { role: Role::NewDevice, epoch: NEXT_EPOCH, .. });
    assert_eq!(nodes[NEW].events.iter().filter(|event| changed(event)).count(), 1);
    assert_eq!(admit(&mut nodes, &mut storages, &keys, NEW), NEW_LINE);
    settle(&mut nodes, &mut storages);
    assert_eq!(stands(&nodes[NEW]), (Role::Member, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert!(nodes[NEW].core.state().ready);
}

#[test]
fn an_owner_key_update_in_a_bootstrapping_ends_it_until_the_epoch_has_a_group_state() {
    let keys = OwnerKeys::new();
    let steps = [
        MessageKind::NewDeviceAnnouncement,
        MessageKind::BootstrapHostAnnouncement,
        MessageKind::BootstrapDeviceAnnouncement,
        MessageKind::Packet,
    ];
    for step in 0..steps.len() {
        let mut memories = memories(&config(), PAIR);
        let (mut nodes, mut storages) = created_group(&mut memories, &keys);
        let code = issue_own(&mut nodes[NEW]);
        nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &code).unwrap();
        start(&mut nodes[NEW], &code);
        // The message of the step is lost, with the owner key updated before it is answered.
        for kind in &steps[..=step] {
            for (node, storage) in nodes.iter_mut().zip(&mut storages) {
                storage.store_all(node);
            }
            let messages = sent(&mut nodes);
            assert!(messages.iter().any(|message| super::unit_bootstrap_support::kind_of(&message.bytes) == *kind));
            if kind != &steps[step] {
                deliver_all(&mut nodes, &messages);
            }
        }
        update(&mut nodes[HOST], &keys, 0);
        settle(&mut nodes, &mut storages);
        assert_eq!(stands(&nodes[HOST]), (Role::Host, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)), "{step}");
        // The host has no group state of its epoch to show, and answers nothing (format 9.9, 11.6).
        assert!(!nodes[NEW].core.is_bootstrapped(), "{step}");
        assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
        approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
        start(&mut nodes[NEW], &code);
        settle(&mut nodes, &mut storages);
        assert!(nodes[NEW].core.is_bootstrapped(), "{step}");
        assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
        assert_eq!(admit(&mut nodes, &mut storages, &keys, NEW), NEW_LINE);
        settle(&mut nodes, &mut storages);
        assert_eq!(nodes[NEW].core.state().role, Role::Member);
    }
}

/// Whether the host `node` has room for one more code.
fn has_room_for_a_code(node: &mut Node<'_>) -> bool {
    let mut code = vec![0; node.core.issued_code_length(false).unwrap()];
    match node.core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut code) {
        Ok((_, code_id)) => node.core.revoke_bootstrapping_code(START, code_id).is_ok(),
        Err(refusal) => {
            assert_eq!(refusal, Status::Capacity);
            false
        }
    }
}

#[test]
fn an_owner_key_update_closes_the_codes_the_host_issued_and_frees_their_places() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let device = nodes[NEW].device();
    let (_, any_device) = issue(&mut nodes[HOST], None);
    let (code, named) = issue(&mut nodes[HOST], Some(&device));
    assert!(!has_room_for_a_code(&mut nodes[HOST]));
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    update(&mut nodes[HOST], &keys, 0);
    // Nothing closes before the update is stored.
    assert_eq!(nodes[HOST].core.state().epoch, FIRST_EPOCH);
    assert!(!has_room_for_a_code(&mut nodes[HOST]));
    storages[HOST].store_all(&mut nodes[HOST]);
    nodes[HOST].take_events();
    assert_eq!(stands(&nodes[HOST]), (Role::Host, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    // The application learns of the epoch first.
    let place = |sought: &dyn Fn(&Event) -> bool| nodes[HOST].events.iter().position(sought).unwrap();
    let changed = place(&|event| matches!(event, Event::EpochChanged { epoch: NEXT_EPOCH, .. }));
    assert!(changed < place(&|event| matches!(event, Event::BootstrappingCodeClosed { .. })));
    let expected = [any_device, named].map(|code_id| (code_id, CodeCloseReason::OwnerKeyUpdated));
    assert_eq!(closed_codes(&mut nodes[HOST]), expected);
    for code_id in [any_device, named] {
        let revoked = nodes[HOST].core.revoke_bootstrapping_code(START, code_id);
        assert_eq!(revoked, Err(Status::InvalidArgument));
    }
    // With the group state of the new epoch the closed code gets no answer, and a third one serves.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    settle(&mut nodes, &mut storages);
    start(&mut nodes[NEW], &code);
    assert_eq!(settle(&mut nodes, &mut storages), [(HOST, Rule::BootstrappingCode)]);
    assert!(!nodes[NEW].core.is_bootstrapped());
    bootstrap(&mut nodes, &mut storages, NEW);
}

/// Fills the table of events of `node` but for one place.
fn leave_room_for_one_event(node: &mut Node<'_>) {
    while node.core.events.room(node.core.event_table) > 1 {
        node.core.report(Event::SessionStarted).unwrap();
    }
}

#[test]
fn codes_closed_while_the_events_are_not_taken_free_their_places_and_are_all_told() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    host.take_events();
    host.events.clear();
    let mut issued = Vec::new();
    for after in 0..UPDATES {
        issued.push((0..TEST_CODES).map(|_| issue(host, None).1).collect::<Vec<_>>());
        assert!(!has_room_for_a_code(host));
        if after == 0 {
            leave_room_for_one_event(host);
        }
        update(host, &keys, after);
        while storage.store_next(&mut host.core).is_some() {}
    }
    // The second update waits until the application was told of the codes that the first one closed.
    assert_eq!(host.core.state().epoch, NEXT_EPOCH);
    storage.store_all(host);
    host.take_events();
    assert_eq!(host.core.state().epoch, NEXT_EPOCH + 1);
    let told: Vec<_> = host
        .events
        .iter()
        .filter_map(|event| match event {
            Event::EpochChanged { epoch, .. } => Some((None, u32::from(*epoch))),
            Event::BootstrappingCodeClosed { reason, code_id, .. } => Some((Some(*reason), *code_id)),
            _ => None,
        })
        .collect();
    let closed = |code_id| (Some(CodeCloseReason::OwnerKeyUpdated), code_id);
    let expected: Vec<_> = (NEXT_EPOCH..)
        .zip(issued)
        .flat_map(|(epoch, codes)| core::iter::once((None, u32::from(epoch))).chain(codes.into_iter().map(closed)))
        .collect();
    assert_eq!(told, expected);
}

#[test]
fn an_owner_key_update_leaves_a_code_of_a_new_device_and_a_short_code_open() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let code = issue_own(&mut nodes[NEW]);
    let mut open = vec![nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &code).unwrap()];
    if first_suite().lengths().short_code_digits.is_some() {
        let mut digits = [0; MAX_SHORT_CODE_DIGITS];
        let count = nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        open.push(nodes[HOST].core.enter_short_code(START, VALID_SECONDS, &digits[..count]).unwrap());
    }
    update(&mut nodes[HOST], &keys, 0);
    settle(&mut nodes, &mut storages);
    assert_eq!(nodes[HOST].core.state().epoch, NEXT_EPOCH);
    assert_eq!(closed_codes(&mut nodes[HOST]), []);
    for code_id in open {
        nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
        assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::Revoked)]);
    }
}

#[test]
fn an_owner_key_update_that_is_undone_or_waits_leaves_the_codes_open() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let (code, _) = issue(&mut nodes[HOST], None);
    // The signatures do not come.
    nodes[HOST].core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    let request = nodes[HOST].core.poll_signature_request().unwrap().unwrap().request_id;
    nodes[HOST].core.cancel_signature_request(request).unwrap();
    // One of its records is not written: what was approved, and then the group copy.
    update(&mut nodes[HOST], &keys, 0);
    for failing in [RecordKind::ApprovedChange, RecordKind::GroupCopy] {
        if failing == RecordKind::GroupCopy {
            nodes[HOST].core.handle_timeout(START).unwrap();
            let written = storages[HOST].store_next(&mut nodes[HOST].core);
            assert_eq!(written.map(|(kind, ..)| kind), Some(RecordKind::ApprovedChange));
        }
        assert_eq!(storages[HOST].fail_next(&mut nodes[HOST].core), Some(failing));
        settle(&mut nodes, &mut storages);
    }
    assert_eq!(nodes[HOST].core.state().epoch, FIRST_EPOCH);
    assert_eq!(closed_codes(&mut nodes[HOST]), []);
    start(&mut nodes[NEW], &code);
    settle(&mut nodes, &mut storages);
    assert!(nodes[NEW].core.is_bootstrapped());
}

#[test]
fn an_owner_key_update_ends_the_exchange_begun_with_a_code_the_host_issued() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let device = nodes[NEW].device();
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let messages = sent(&mut nodes);
    deliver_all(&mut nodes, &messages);
    assert!(nodes[HOST].core.exchange(FIRST_EXCHANGE).is_some());
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
    nodes[HOST].take_events();
    // The event names the new device that was answered with the code.
    let names_it = |event: &Event| {
        matches!(event, Event::BootstrappingCodeClosed { device: named, reason: CodeCloseReason::OwnerKeyUpdated, .. }
            if *named == device)
    };
    assert_eq!(nodes[HOST].events.iter().filter(|event| names_it(event)).count(), 1);
}

#[test]
fn a_bootstrapped_device_becomes_the_host_by_a_group_copy() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    bootstrap(&mut nodes, &mut storages, OTHER);
    let copy = copy_of(&storages[HOST]);
    assert_eq!(nodes[NEW].core.update_owner_key(START, keys.next(0), keys.next(1)), Err(Status::NotHost));
    give_copy(&mut nodes[NEW].core, &copy, keys.public(1), COPY_PART).unwrap();
    storages[NEW].store_all(&mut nodes[NEW]);
    // The copy alone changes nothing of what it is.
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, FIRST_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    nodes[NEW].events.clear();
    update(&mut nodes[NEW], &keys, 0);
    storages[NEW].store_all(&mut nodes[NEW]);
    assert_eq!(stands(&nodes[NEW]), (Role::HostWithoutGroupState, NEXT_EPOCH, None));
    for kind in [RecordKind::ShownGroupState, RecordKind::GroupState, RecordKind::HostLine] {
        assert!(!storages[NEW].has(kind), "{kind:?}");
    }
    let changed = |event: &Event| matches!(event, Event::EpochChanged { role: Role::HostWithoutGroupState, .. });
    assert!(nodes[NEW].events.iter().any(changed));
    // It holds no admission request, and adds itself.
    assert_eq!(nodes[NEW].core.admission_request(0), Err(Status::Empty));
    nodes[NEW].core.draft_begin().unwrap();
    assert_eq!(nodes[NEW].core.draft_add_member(None, GIVEN_NAME), Ok(NEW_LINE));
    nodes[HOST].events.clear();
    {
        let (node, storage) = (&mut nodes[NEW], &mut storages[NEW]);
        approve_drafted(node, storage, &keys);
    }
    assert_eq!(stands(&nodes[NEW]), (Role::Host, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    settle(&mut nodes, &mut storages);
    // The host before is a group member, and no admission request passes to the new one (format 8.5).
    assert_eq!(nodes[HOST].events.iter().filter(|event| event.kind() == EVENT_KIND_HOST_LOST).count(), 1);
    assert_eq!(stands(&nodes[HOST]), (Role::Member, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert!(!storages[HOST].has(RecordKind::AdmissionRequest));
    assert_eq!(nodes[NEW].core.admission_request(0), Err(Status::Empty));
    assert!(nodes[..PAIR].iter().all(|node| node.core.state().ready));
}

#[test]
fn a_bootstrapped_device_takes_a_copy_with_a_later_group_state_that_does_not_name_it() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    // The group owner approves a group state after the bootstrapping, with the line of the host alone; the
    // device does not have it from the network.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let copy = copy_of(&storages[HOST]);
    // No group state that the device held named it, so nothing removed it (format 11.5, check 6).
    give_copy(&mut nodes[NEW].core, &copy, keys.public(1), COPY_PART).unwrap();
    storages[NEW].store_all(&mut nodes[NEW]);
    // It goes on as before, with the group state it was shown, and holds the copy beside it.
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, FIRST_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert!(storages[NEW].has(RecordKind::RecoveryKeyProof));
    let copied = |core: &Core<'_>| {
        let shown = core.whole_group_state(GroupStateSource::Copy).unwrap();
        (shown.group_state_number, shown.line_count)
    };
    assert_eq!(copied(&nodes[NEW].core), (Some(NEXT_STATE_NUMBER), HOST_LINE.get() + 1));
    // Its request waits at the host, whose certificate of the later group state it does not take.
    let discarded = settle(&mut nodes, &mut storages);
    assert!(discarded.iter().all(|by| *by == (NEW, Rule::GroupStateNumber)), "{discarded:?}");
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, FIRST_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert_eq!(copied(&nodes[NEW].core), (Some(NEXT_STATE_NUMBER), HOST_LINE.get() + 1));
    assert!(!request_number(&nodes, NEW).is_empty());
    // It becomes the host as any device with a copy: it adds its own line, and no admission request passes
    // to it (format 8.5).
    update(&mut nodes[NEW], &keys, 0);
    storages[NEW].store_all(&mut nodes[NEW]);
    assert_eq!(stands(&nodes[NEW]), (Role::HostWithoutGroupState, NEXT_EPOCH, None));
    assert_eq!(copied(&nodes[NEW].core), (Some(NEXT_STATE_NUMBER), HOST_LINE.get() + 1));
    nodes[NEW].core.draft_begin().unwrap();
    assert_eq!(nodes[NEW].core.draft_add_member(None, GIVEN_NAME), Ok(NEW_LINE));
    {
        let (node, storage) = (&mut nodes[NEW], &mut storages[NEW]);
        approve_drafted(node, storage, &keys);
    }
    settle(&mut nodes, &mut storages);
    assert_eq!(stands(&nodes[NEW]), (Role::Host, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert_eq!(stands(&nodes[HOST]), (Role::Member, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert!(!storages[HOST].has(RecordKind::AdmissionRequest));
    assert_eq!(nodes[NEW].core.admission_request(0), Err(Status::Empty));
    assert!(nodes.iter().all(|node| node.core.state().ready));
}

#[test]
fn a_bootstrapped_device_takes_a_copy_with_a_later_group_state_that_names_it() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    // The group owner admits the device, which does not have that group state from the network yet.
    let line = admit(&mut nodes, &mut storages, &keys, NEW);
    let copy = copy_of(&storages[HOST]);
    give_copy(&mut nodes[NEW].core, &copy, keys.public(1), COPY_PART).unwrap();
    storages[NEW].store_all(&mut nodes[NEW]);
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, FIRST_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    let shown = nodes[NEW].core.whole_group_state(GroupStateSource::Copy).unwrap();
    assert_eq!((shown.group_state_number, shown.line_count), (Some(NEXT_STATE_NUMBER), line.get() + 1));
    // The group state from the network makes it a group member, which holds the copy still.
    settle(&mut nodes, &mut storages);
    assert_eq!(stands(&nodes[NEW]), (Role::Member, FIRST_EPOCH, Some(NEXT_STATE_NUMBER)));
    assert!(nodes[NEW].core.whole_group_state(GroupStateSource::Copy).is_ok());
}

#[test]
fn a_bootstrapped_device_reports_each_owner_key_update_of_a_group_copy() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    // The group owner updates the owner key twice; the device gets neither update from the network.
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    update(&mut nodes[HOST], &keys, 1);
    storages[HOST].store_all(&mut nodes[HOST]);
    let copy = copy_of(&storages[HOST]);
    // Its table of events is full, so it reports the epochs one at a time, as the application takes its
    // events.
    let (new, storage) = (&mut nodes[NEW], &mut storages[NEW]);
    new.event_kinds();
    fill_events(&mut new.core);
    give_copy(&mut new.core, &copy, keys.next(2), COPY_PART).unwrap();
    let taken = [NEXT_EPOCH, THIRD_EPOCH].map(|epoch| (epoch, Some(FIRST_GROUP_STATE_NUMBER), Role::NewDevice));
    assert_eq!(epochs_reported(new, storage), taken);
    // It is a bootstrapped device still, in the last epoch.
    assert_eq!(stands(new), (Role::NewDevice, THIRD_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
}

#[test]
fn an_update_made_on_the_host_ends_what_was_approved_on_a_bootstrapped_device_whose_copy_was_not_saved() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let before = storages[NEW].kept();
    give_copy(&mut nodes[NEW].core, &copy_of(&storages[HOST]), keys.public(1), COPY_PART).unwrap();
    storages[NEW].store_all(&mut nodes[NEW]);
    nodes[NEW].core.update_owner_key(START, keys.next(0), keys.next(2)).unwrap();
    keys.answer(&mut nodes[NEW].core);
    assert_eq!(storages[NEW].store_next(&mut nodes[NEW].core).map(|(kind, ..)| kind), Some(RecordKind::ApprovedChange));
    assert_eq!(storages[NEW].fail_next(&mut nodes[NEW].core), Some(RecordKind::GroupCopy));
    update(&mut nodes[HOST], &keys, 0);
    settle(&mut nodes, &mut storages);
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    assert!(nodes[NEW].core.is_bootstrapped());
    assert_eq!(storages[NEW].kept(), before);
}

#[test]
fn a_bootstrapped_device_that_takes_a_copy_loses_nothing_with_the_power() {
    let keys = OwnerKeys::new();
    let configuration = config();
    let mut memories = memories(&configuration, PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let copy = copy_of(&storages[HOST]);
    let before = held(&nodes[NEW].core, &storages[NEW]);
    let take = |node: &mut Node<'_>| give_copy(&mut node.core, &copy, keys.public(1), COPY_PART).unwrap();
    let reached = lose_power_at_every_record(&configuration, &keys, &storages[NEW], &take);
    write_every_part_of_every_set(&configuration, &keys, &storages[NEW], &take, &reached);
    let last = reached.last().unwrap().clone();
    assert!(reached.iter().all(|held| [&before, &last].contains(&held)), "{reached:?}");
    assert_eq!(last.0, Role::NewDevice);
    assert!(last.3.contains(&(RecordKind::RecoveryKeyProof, 0)));
    // With the copy, the owner key update.
    give_copy(&mut nodes[NEW].core, &copy, keys.public(1), COPY_PART).unwrap();
    storages[NEW].store_all(&mut nodes[NEW]);
    let reached = lose_power_at_every_record(&configuration, &keys, &storages[NEW], &|node| update(node, &keys, 0));
    write_every_part_of_every_set(&configuration, &keys, &storages[NEW], &|node| update(node, &keys, 0), &reached);
    let last = reached.last().unwrap().clone();
    let with_copy = held(&nodes[NEW].core, &storages[NEW]);
    assert!(reached.iter().all(|held| [&with_copy, &last].contains(&held)), "{reached:?}");
    assert_eq!((last.0, last.1), (Role::HostWithoutGroupState, NEXT_EPOCH));
    assert!(!last.3.iter().any(|(kind, _)| [RecordKind::ShownGroupState, RecordKind::HostLine].contains(kind)));
}

#[test]
fn a_copy_given_to_a_device_whose_group_shown_is_not_whole_is_deleted_with_it() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    let before = storages[NEW].kept();
    give_copy(&mut nodes[NEW].core, &copy_of(&storages[HOST]), keys.public(1), COPY_PART).unwrap();
    storages[NEW].store_all(&mut nodes[NEW]);
    // What the owner approved with the copy is written first, and the power is lost.
    update(&mut nodes[NEW], &keys, 0);
    keys.answer(&mut nodes[NEW].core);
    let (kind, index, _) = storages[NEW].store_next(&mut nodes[NEW].core).unwrap();
    assert_eq!(kind, RecordKind::ApprovedChange);
    assert!(storages[NEW].kept().contains(&(kind, index)));
    let of_copy: Vec<_> = storages[NEW].kept().into_iter().filter(|record| !before.contains(record)).collect();
    assert!(!of_copy.is_empty());
    // The record says that another group state was shown, whose records were not written.
    let mut number = storages[NEW].bytes_of(RecordKind::ShownGroupState, ONLY_INDEX);
    super::records::encode_shown_group_state(NEXT_STATE_NUMBER, &mut number).unwrap();
    storages[NEW].put(RecordKind::ShownGroupState, ONLY_INDEX, number);
    let mut memory = Memory::new(&config(), 0);
    let mut node = storages[NEW].start(&mut memory, config());
    storages[NEW].store_all(&mut node);
    assert_eq!(node.core.state().role, Role::Outside);
    assert!(!of_copy.iter().any(|record| storages[NEW].kept().contains(record)));
}

#[test]
fn a_draft_approved_on_the_host_leaves_the_exchange_with_a_new_device() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let begun = |node: &Node<'_>| node.core.exchange(FIRST_EXCHANGE).is_some();
    for _ in 0..MOST_ROUNDS {
        if begun(&nodes[HOST]) {
            break;
        }
        let messages = sent(&mut nodes);
        deliver_all(&mut nodes, &messages);
    }
    assert!(begun(&nodes[HOST]));
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    assert_eq!(stands(&nodes[HOST]), (Role::Host, FIRST_EPOCH, Some(NEXT_STATE_NUMBER)));
    assert!(begun(&nodes[HOST]));
}

#[test]
fn a_group_created_on_a_device_ends_its_bootstrapping() {
    let keys = OwnerKeys::new();
    // After so many records of the group shown, the group owner signs.
    for records in 0..=1 {
        let mut memories = memories(&config(), PAIR);
        let (mut nodes, mut storages) = created_group(&mut memories, &keys);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let suite = u32::from(first_suite().value());
        nodes[NEW].core.create_group(suite, keys.public(1), keys.public(2)).unwrap();
        for _ in 0..PAIR {
            for (node, storage) in nodes.iter_mut().zip(&mut storages) {
                storage.store_all(node);
            }
            let messages = sent(&mut nodes);
            deliver_all(&mut nodes, &messages);
        }
        for _ in 0..PAIR {
            storages[HOST].store_all(&mut nodes[HOST]);
            let messages = super::unit_pipes_support::collect(&mut nodes);
            deliver_all(&mut nodes, &messages);
        }
        assert!((0..records).all(|_| storages[NEW].store_next(&mut nodes[NEW].core).is_some()));
        assert_eq!(storages[NEW].has(RecordKind::ShownGroupState), records == 1);
        assert_eq!(keys.answer(&mut nodes[NEW].core).len(), 1);
        storages[NEW].store_all(&mut nodes[NEW]);
        assert_eq!(stands(&nodes[NEW]), (Role::HostWithoutGroupState, FIRST_EPOCH, None), "{records}");
        assert!(!storages[NEW].has(RecordKind::ShownGroupState), "{records}");
        assert!(!nodes[NEW].events.iter().any(|event| event.kind() == EVENT_KIND_BOOTSTRAPPED));
        // Such a host is no new device.
        assert_eq!(nodes[NEW].core.start_bootstrapping(START, &code, GIVEN_NAME), Err(Status::WrongState));
        assert_eq!(nodes[NEW].core.issue_device_bootstrapping_code(&mut vec![0; code.len()]), Err(Status::WrongState));
        draft_first(&mut nodes[NEW].core);
        approve_drafted(&mut nodes[NEW], &mut storages[NEW], &keys);
        assert_eq!(nodes[NEW].core.state().role, Role::Host);
    }
}

/// A new device of [`created_group`] whose announcement of its bootstrapping is made and not taken by the
/// application, on which the group owner then creates a group: before the records of that group are written.
fn created_while_an_announcement_waits(nodes: &mut [Node<'_>], storages: &mut [Storage], keys: &OwnerKeys) {
    storages[NEW].store_all(&mut nodes[NEW]);
    let suite = u32::from(first_suite().value());
    nodes[NEW].core.create_group(suite, keys.public(1), keys.public(2)).unwrap();
    assert_eq!(keys.answer(&mut nodes[NEW].core).len(), 1);
}

#[test]
fn an_announcement_that_waits_is_not_sent_once_a_group_is_created_on_the_device() {
    let keys = OwnerKeys::new();
    for short in [false, true] {
        if short && first_suite().lengths().short_code_digits.is_none() {
            continue;
        }
        let mut memories = memories(&config(), PAIR);
        let (mut nodes, mut storages) = created_group(&mut memories, &keys);
        if short {
            let mut digits = [0; MAX_SHORT_CODE_DIGITS];
            nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
            storages[NEW].store_all(&mut nodes[NEW]);
            nodes[NEW].core.open_short_code_window(START, VALID_SECONDS, GIVEN_NAME).unwrap();
        } else {
            let (code, _) = issue(&mut nodes[HOST], None);
            start(&mut nodes[NEW], &code);
        }
        created_while_an_announcement_waits(&mut nodes, &mut storages, &keys);
        assert!(super::unit_pipes_support::collect(&mut nodes[NEW..]).is_empty(), "short code: {short}");
        storages[NEW].store_all(&mut nodes[NEW]);
        draft_first(&mut nodes[NEW].core);
        approve_drafted(&mut nodes[NEW], &mut storages[NEW], &keys);
        assert_eq!(nodes[NEW].core.state().role, Role::Host, "short code: {short}");
    }
}

#[test]
fn no_signature_of_an_announcement_is_waited_for_once_a_group_is_created_on_the_device() {
    let keys = OwnerKeys::new();
    let external = config_with(managing_limits(), KeyLocation::External);
    let mut external_memory = Memory::new(&external, 0);
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let (_, public) = key_pair_from(suite_crypto(first_suite()).unwrap(), Signer::Device, EXTERNAL_KEY_BYTES);
    let (code, _) = issue(&mut nodes[HOST], None);
    nodes[NEW].core = external_core(&mut external_memory, external, &public);
    start(&mut nodes[NEW], &code);
    storages[NEW].store_all(&mut nodes[NEW]);
    let new = &mut nodes[NEW].core;
    new.create_group(u32::from(first_suite().value()), keys.public(1), keys.public(2)).unwrap();
    let request = new.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::NewDeviceAnnouncement);
    let request_id = request.request_id;
    assert_eq!(keys.answer(new).len(), 1);
    let signature = vec![0; first_suite().lengths().device_signature];
    assert_eq!(new.supply_signature(request_id, &signature), Err(Status::InvalidArgument));
    assert_eq!(new.cancel_signature_request(request_id), Err(Status::InvalidArgument), "not open");
    assert_eq!(new.last_error().unwrap().rule, Rule::None);
    storages[NEW].store_all(&mut nodes[NEW]);
    assert_eq!(nodes[NEW].core.state().role, Role::HostWithoutGroupState);
}

/// The records of a group state shown, in the order in which a new device writes them.
const SHOWN_KINDS: [RecordKind; 4] =
    [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group];
/// The records that only a device with a group state shown, or a group member, has.
const OF_A_GROUP_STATE: [RecordKind; 4] =
    [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::OwnLine];

/// Bootstraps the new device of [`created_group`] until the records of the group state it is shown wait on
/// it, and writes `written` of them.
fn write_some_of_the_group_shown(nodes: &mut [Node<'_>], storages: &mut [Storage], written: usize) {
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    for _ in 0..PAIR {
        for (node, storage) in nodes.iter_mut().zip(storages.iter_mut()) {
            storage.store_all(node);
        }
        let messages = sent(nodes);
        deliver_all(nodes, &messages);
    }
    for _ in 0..PAIR {
        storages[HOST].store_all(&mut nodes[HOST]);
        let messages = super::unit_pipes_support::collect(nodes);
        deliver_all(nodes, &messages);
    }
    let kinds: Vec<_> = (0..written).map(|_| storages[NEW].store_next(&mut nodes[NEW].core).unwrap().0).collect();
    assert_eq!(kinds, SHOWN_KINDS[..written]);
}

/// What a new device has stored when it loses its power after `written` records of the group state it is
/// shown, and a group copy of the host that bootstrapped it.
fn interrupted_bootstrapping(keys: &OwnerKeys, written: usize) -> (Storage, Vec<u8>) {
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, keys);
    write_some_of_the_group_shown(&mut nodes, &mut storages, written);
    (storages[NEW].clone(), copy_of(&storages[HOST]))
}

/// Checks that nothing of a group state shown is left among the records of `held`.
fn assert_nothing_shown_is_left(held: &Held, case: usize) {
    let left: Vec<_> = held.3.iter().filter(|(kind, _)| OF_A_GROUP_STATE.contains(kind)).collect();
    assert_eq!(left, Vec::<&(RecordKind, u32)>::new(), "after {case} records");
}

#[test]
fn a_group_created_after_a_bootstrapping_that_lost_its_power_is_held_over_every_start() {
    let keys = OwnerKeys::new();
    let configuration = config();
    let suite = u32::from(first_suite().value());
    let create = |node: &mut Node<'_>| node.core.create_group(suite, keys.public(1), keys.public(2)).unwrap();
    for written in 1..SHOWN_KINDS.len() {
        let (storage, _) = interrupted_bootstrapping(&keys, written);
        let reached = lose_power_at_every_record(&configuration, &keys, &storage, &create);
        write_every_part_of_every_set(&configuration, &keys, &storage, &create, &reached);
        let last = reached.last().unwrap();
        assert_eq!((last.0, last.1), (Role::HostWithoutGroupState, FIRST_EPOCH), "after {written} records");
        assert!(reached.iter().all(|held| [Role::Outside, last.0].contains(&held.0)), "{reached:?}");
        assert_nothing_shown_is_left(last, written);
    }
}

/// A group is created on the new device of [`created_group`] after `written` records of the group state it is
/// shown, the next of which failed if `fails`; what the device holds then, and after it is started again.
fn create_after_some_of_the_group_shown(keys: &OwnerKeys, written: usize, fails: bool) -> [Held; PAIR] {
    let configuration = config();
    let mut memories = memories(&configuration, PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, keys);
    write_some_of_the_group_shown(&mut nodes, &mut storages, written);
    if fails {
        assert_eq!(storages[NEW].fail_next(&mut nodes[NEW].core), Some(SHOWN_KINDS[written]));
    }
    let suite = u32::from(first_suite().value());
    nodes[NEW].core.create_group(suite, keys.public(1), keys.public(2)).unwrap();
    assert_eq!(keys.answer(&mut nodes[NEW].core).len(), 1);
    storages[NEW].store_all(&mut nodes[NEW]);
    let before = held(&nodes[NEW].core, &storages[NEW]);
    let mut memory = Memory::new(&configuration, u8::MAX);
    let mut node = storages[NEW].start(&mut memory, configuration);
    storages[NEW].store_all(&mut node);
    [before, held(&node.core, &storages[NEW])]
}

#[test]
fn a_group_created_while_the_records_of_a_group_state_shown_are_written_is_held_over_a_start() {
    let keys = OwnerKeys::new();
    for written in 1..SHOWN_KINDS.len() {
        for fails in [false, true] {
            let [before, after] = create_after_some_of_the_group_shown(&keys, written, fails);
            assert_eq!((before.0, before.1), (Role::HostWithoutGroupState, FIRST_EPOCH), "{written} {fails}");
            assert_nothing_shown_is_left(&before, written);
            assert_eq!(after, before, "{written} {fails}");
        }
    }
}

#[test]
fn a_bootstrapping_after_one_that_lost_its_power_keeps_the_records_it_writes() {
    let keys = OwnerKeys::new();
    let configuration = config();
    // At least one record of the group state shown is left to delete.
    for written in PAIR..SHOWN_KINDS.len() {
        let mut memories = memories(&configuration, PAIR);
        let mut restarted = Memory::new(&configuration, u8::MAX);
        let (mut nodes, mut storages) = created_group(&mut memories, &keys);
        write_some_of_the_group_shown(&mut nodes, &mut storages, written);
        nodes[NEW] = storages[NEW].start(&mut restarted, configuration);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        // The deletion of what was left fails: it is tried again later, and the next group state shown waits.
        storages[NEW].fail_deletion_of(&mut nodes[NEW], RecordKind::HostLine);
        settle(&mut nodes, &mut storages);
        assert!(!nodes[NEW].core.is_bootstrapped(), "after {written} records");
        nodes[NEW].core.handle_timeout(RETRY_TIME).unwrap();
        settle(&mut nodes, &mut storages);
        assert!(nodes[NEW].core.is_bootstrapped(), "after {written} records");
        let before = held(&nodes[NEW].core, &storages[NEW]);
        assert!(SHOWN_KINDS.iter().all(|kind| storages[NEW].has(*kind)), "{before:?}");
        let mut memory = Memory::new(&configuration, u8::MAX);
        let node = storages[NEW].start(&mut memory, configuration);
        assert!(node.core.is_bootstrapped(), "after {written} records");
        assert_eq!(held(&node.core, &storages[NEW]), before, "after {written} records");
    }
}

#[test]
fn a_copy_taken_after_a_bootstrapping_that_lost_its_power_is_held_over_every_start() {
    let keys = OwnerKeys::new();
    let configuration = config();
    for written in 1..SHOWN_KINDS.len() {
        let (mut storage, copy) = interrupted_bootstrapping(&keys, written);
        let take = |node: &mut Node<'_>| give_copy(&mut node.core, &copy, keys.public(1), COPY_PART).unwrap();
        let reached = lose_power_at_every_record(&configuration, &keys, &storage, &take);
        write_every_part_of_every_set(&configuration, &keys, &storage, &take, &reached);
        let last = reached.last().unwrap();
        assert!(last.3.contains(&(RecordKind::RecoveryKeyProof, ONLY_INDEX)), "after {written} records");
        assert_nothing_shown_is_left(last, written);
        // With the copy, the owner key update.
        let mut memory = Memory::new(&configuration, 0);
        let mut node = storage.start(&mut memory, configuration);
        storage.store_all(&mut node);
        take(&mut node);
        storage.store_all(&mut node);
        let update = |node: &mut Node<'_>| update(node, &keys, 0);
        let reached = lose_power_at_every_record(&configuration, &keys, &storage, &update);
        let last = reached.last().unwrap();
        assert_eq!((last.0, last.1), (Role::HostWithoutGroupState, NEXT_EPOCH), "after {written} records");
        assert_nothing_shown_is_left(last, written);
    }
}

#[test]
fn a_device_on_which_a_group_is_created_opens_no_window_for_its_short_code() {
    let suite = first_suite();
    if suite.lengths().short_code_digits.is_none() {
        return;
    }
    let keys = OwnerKeys::new();
    let mut memory = Memory::new(&config(), 0);
    let (mut new, mut storage) = new_device(&mut memory, config(), NEW);
    new.core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut [0; MAX_SHORT_CODE_DIGITS]).unwrap();
    storage.store_all(&mut new);
    new.core.create_group(u32::from(suite.value()), keys.public(1), keys.public(2)).unwrap();
    assert_eq!(new.core.open_short_code_window(START, VALID_SECONDS, GIVEN_NAME), Err(Status::WrongState));
    assert!(new.core.session.is_none(), "no session began");
}

/// The two records of a short code, in the order in which they are deleted.
const CODE_RECORDS: [RecordKind; 2] = [RecordKind::ShortCodeRegistration, RecordKind::ShortCodeFailures];

/// The deletions of the records of a short code, as [`Storage::store_all`] tells of them.
fn deletions_of_a_code() -> Vec<Written> {
    CODE_RECORDS.into_iter().map(|kind| (kind, ONLY_INDEX, true)).collect()
}

/// Issues a short code on `node`; its records.
fn short_code_records(node: &mut Node<'_>, storage: &mut Storage) -> Vec<(RecordKind, Vec<u8>)> {
    node.core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut [0; MAX_SHORT_CODE_DIGITS]).unwrap();
    storage.store_all(node);
    CODE_RECORDS.into_iter().map(|kind| (kind, storage.bytes_of(kind, ONLY_INDEX))).collect()
}

#[test]
fn a_device_that_becomes_a_host_deletes_the_records_of_its_short_code() {
    if first_suite().lengths().short_code_digits.is_none() {
        return;
    }
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), 1);
    let (_, storages) = created_group(&mut memories, &keys);
    let copy = copy_of(&storages[HOST]);
    let create_group = |node: &mut Node<'_>| create(node, &keys);
    let take_copy = |node: &mut Node<'_>| give_copy(&mut node.core, &copy, keys.public(1), COPY_PART).unwrap();
    let becomes_a_host: [&dyn Fn(&mut Node<'_>); 2] = [&create_group, &take_copy];
    for become_host in becomes_a_host {
        let mut memory = Memory::new(&config(), 0);
        let (mut new, mut storage) = new_device(&mut memory, config(), NEW);
        let code = short_code_records(&mut new, &mut storage);
        become_host(&mut new);
        let written = storage.store_all(&mut new);
        assert_eq!(new.core.state().role, Role::HostWithoutGroupState);
        // What makes it a host is written first.
        let (first, last) = written.split_at(written.len().checked_sub(CODE_RECORDS.len()).unwrap());
        assert_eq!(last, deletions_of_a_code());
        assert!(first.iter().any(|(kind, _, _)| *kind == RecordKind::RecoveryKeyProof), "{first:?}");
        assert!(new.core.areas.own_short_code.iter().all(|byte| *byte == 0));
        // Records left by a loss of power are deleted after the next start.
        for (kind, bytes) in code {
            storage.put(kind, ONLY_INDEX, bytes);
        }
        let mut memory = Memory::new(&config(), 0);
        let mut again = storage.start(&mut memory, config());
        let written = storage.store_all(&mut again);
        assert_eq!(again.core.state().role, Role::HostWithoutGroupState);
        assert!(deletions_of_a_code().iter().all(|deletion| written.contains(deletion)), "{written:?}");
        assert!(again.core.areas.own_short_code.iter().all(|byte| *byte == 0));
        assert!(CODE_RECORDS.into_iter().all(|kind| !storage.has(kind)));
    }
}

#[test]
fn a_group_member_deletes_the_records_of_a_short_code_it_is_given_back() {
    if first_suite().lengths().short_code_digits.is_none() {
        return;
    }
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let code = short_code_records(&mut nodes[NEW], &mut storages[NEW]);
    bootstrap(&mut nodes, &mut storages, NEW);
    assert!(CODE_RECORDS.into_iter().all(|kind| !storages[NEW].has(kind)));
    admit(&mut nodes, &mut storages, &keys, NEW);
    settle(&mut nodes, &mut storages);
    for (kind, bytes) in code {
        storages[NEW].put(kind, ONLY_INDEX, bytes);
    }
    let mut memory = Memory::new(&config(), 0);
    let mut again = storages[NEW].start(&mut memory, config());
    let written = storages[NEW].store_all(&mut again);
    assert_eq!(again.core.state().role, Role::Member);
    assert!(deletions_of_a_code().iter().all(|deletion| written.contains(deletion)), "{written:?}");
    assert!(again.core.areas.own_short_code.iter().all(|byte| *byte == 0));
    assert!(CODE_RECORDS.into_iter().all(|kind| !storages[NEW].has(kind)));
}

#[test]
fn a_device_bootstrapped_first_creates_no_group() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let suite = u32::from(first_suite().value());
    nodes[NEW].core.create_group(suite, keys.public(1), keys.public(2)).unwrap();
    // A second bootstrapping is not begun beside it.
    assert_eq!(nodes[NEW].core.start_bootstrapping(START, &code, GIVEN_NAME), Err(Status::WrongState));
    settle(&mut nodes, &mut storages);
    assert!(nodes[NEW].core.is_bootstrapped());
    // Its creation is dropped: nothing waits for the signature.
    assert!(keys.answer(&mut nodes[NEW].core).is_empty());
    assert!(!storages[NEW].has(RecordKind::RecoveryKeyProof));
    assert_eq!(nodes[NEW].core.create_group(suite, keys.public(1), keys.public(2)), Err(Status::WrongState));
}

#[test]
fn a_group_state_update_packet_lost_goes_again_with_the_next_certificate() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), PAIR);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    admit(&mut nodes, &mut storages, &keys, NEW);
    storages[HOST].store_all(&mut nodes[HOST]);
    // Every packet that would tell the device of it is lost.
    assert!(!sent(&mut nodes).is_empty());
    assert_eq!(stands(&nodes[NEW]), (Role::NewDevice, FIRST_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
    // A bootstrapped device takes no certificate and asks for nothing: the host gives the group state again.
    nodes[HOST].core.certify_group_state(START).unwrap();
    settle(&mut nodes, &mut storages);
    assert_eq!(stands(&nodes[NEW]), (Role::Member, FIRST_EPOCH, Some(NEXT_STATE_NUMBER)));
    // From the line of the new group member on, it gets the certificate alone.
    settle(&mut nodes, &mut storages);
    let peer = nodes[HOST].core.peer_table.iter().find_map(|entry| entry.peer.as_ref()).unwrap();
    assert_eq!((peer.unnamed_from, peer.update_owed), (None, None));
}

#[test]
fn a_device_admitted_whose_first_line_packet_is_lost_goes_on_with_the_group() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    for new in [NEW, OTHER] {
        bootstrap(&mut nodes, &mut storages, new);
    }
    admit(&mut nodes, &mut storages, &keys, NEW);
    storages[HOST].store_all(&mut nodes[HOST]);
    let messages = sent(&mut nodes);
    deliver_all(&mut nodes, &messages);
    storages[NEW].store_all(&mut nodes[NEW]);
    assert_eq!(stands(&nodes[NEW]), (Role::Member, FIRST_EPOCH, Some(NEXT_STATE_NUMBER)));
    // What it sends from then on is lost: nothing shows the host that it holds the group state.
    assert!(sent(&mut nodes).iter().any(|message| message.from == NEW));
    let accepted = |node: &Node<'_>| node.core.group.unwrap().certificate;
    let before = accepted(&nodes[NEW]);
    nodes[HOST].core.certify_group_state(START).unwrap();
    settle(&mut nodes, &mut storages);
    assert_ne!(accepted(&nodes[NEW]), before);
    // It learns of the next group state and asks for it.
    admit(&mut nodes, &mut storages, &keys, OTHER);
    settle(&mut nodes, &mut storages);
    for new in [NEW, OTHER] {
        assert_eq!(stands(&nodes[new]), (Role::Member, FIRST_EPOCH, Some(NEXT_STATE_NUMBER.plus(1))));
    }
    assert!(
        nodes[HOST]
            .core
            .peer_table
            .iter()
            .filter_map(|entry| entry.peer.as_ref())
            .all(|peer| peer.unnamed_from.is_none())
    );
}

/// Writes every record of the host of `nodes` but the deletions of its admission requests, which the
/// application cannot do; how many of them there were.
fn store_without_deletions(nodes: &mut [Node<'_>], storages: &mut [Storage]) -> usize {
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    let mut failed = 0_usize;
    while let Some(polled) = poll_record(&mut host.core) {
        if (polled.kind, polled.operation) == (RecordKind::AdmissionRequest, StoreOperation::Delete) {
            host.core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
            failed = failed.checked_add(1).unwrap();
        } else {
            storage.confirm(&mut host.core, polled);
        }
        host.take_events();
    }
    failed
}

#[test]
fn a_request_of_a_device_admitted_whose_record_stayed_is_deleted_at_the_next_start_and_not_given() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&config(), DEVICES);
    let mut again = Memory::new(&config(), 0);
    let (mut nodes, mut storages) = created_group(&mut memories, &keys);
    bootstrap(&mut nodes, &mut storages, NEW);
    bootstrap(&mut nodes, &mut storages, OTHER);
    // The group owner admits the first device; the record of its request cannot be deleted.
    let number = request_number(&nodes, NEW);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    host.core.draft_add_member(Some(&number), GIVEN_NAME).unwrap();
    host.core.approve_draft(START, &keys.owner_of(&host.core)).unwrap();
    assert_eq!(keys.answer(&mut host.core).len(), 1);
    assert_eq!(store_without_deletions(&mut nodes, &mut storages), 1);
    let requests =
        |storage: &Storage| storage.kept().iter().filter(|(kind, _)| *kind == RecordKind::AdmissionRequest).count();
    assert_eq!(requests(&storages[HOST]), PAIR);
    let other = nodes[OTHER].device();
    let held = |host: &Node<'_>| {
        let positions = 0..TEST_REQUESTS;
        positions.filter_map(|position| host.core.admission_request(position).ok().map(|held| held.device)).collect()
    };
    let given: Vec<_> = held(&nodes[HOST]);
    assert_eq!(given, [other]);
    // After a restart the host has both records, and a certificate of the group state that names the device.
    assert!(storages[HOST].has(RecordKind::GroupStateCertificate));
    nodes[HOST] = storages[HOST].start(&mut again, config());
    let given: Vec<_> = held(&nodes[HOST]);
    assert_eq!(given, [other], "the request of a group member is not given");
    storages[HOST].store_all(&mut nodes[HOST]);
    assert_eq!(requests(&storages[HOST]), 1, "its record is deleted");
    let given: Vec<_> = held(&nodes[HOST]);
    assert_eq!(given, [other]);
}
