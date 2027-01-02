// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a group copy taken on a device that is to become the host (format 11.5), and of the
//! whole change of the host from there (format 11.6): on a new device and on a group member, with the
//! former host at work and as a group member afterwards.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::{Config, Limits, MIN_KEPT_OWNER_KEY_UPDATES};
use super::events::{EVENT_KIND_EPOCH_CHANGED, Event};
use super::names::{GroupStateSource, KeyLocation, RecordKind, Role, Rule, StopReason};
use super::records::ONLY_INDEX;
use super::session::SIGNING_KEY_OWNER;
use super::transmit::Destination;
use super::unit_chain::LIST_LENGTH;
use super::unit_group_support::{TEST_EPOCH, TestGroup, confirming_key_pair};
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::{START, poll_message};
use super::unit_state::{EARLIER, LATER, anyone};
use super::unit_support::*;
use crate::codec::{
    Element, FIRST_GROUP_STATE_NUMBER, GroupCopy, LineIndex, MAX_TAIL_LENGTH, MESSAGE_HEADER_LENGTH, MessageKind,
    Number, OWN_MAJOR_VERSION, OWN_MINOR_VERSION, PACKET_HEADER_LENGTH, Reader,
};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The epoch after the first of the tests.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The epoch after it.
const THIRD_EPOCH: u16 = NEXT_EPOCH + 1;
/// The position of a new device in a test.
const NEW_DEVICE: usize = 3;
/// The owner key updates made one after the other in a test.
const UPDATES_IN_A_ROW: usize = 2;
/// The display name of a new device.
const NEW_NAME: &[u8] = b"new host";
/// The parts a copy is given in, in bytes: of one byte, in the middle of messages, and whole.
const PARTS: [usize; 3] = [1, 100, usize::MAX];
/// A length of a part that ends in the middle of the first message of a copy.
const FIRST_PART: usize = 20;
/// The bits a test changes of a byte.
const CHANGED: u8 = 1;
/// A major version that no message has.
const NO_MAJOR_VERSION: u8 = 0;
/// A byte no kind of message has.
const UNKNOWN_KIND: u8 = 0xEE;
/// The bytes from one the test changes to the next.
const STRIDE: usize = 37;
/// The place of the minor version in the header of a message.
const MINOR_VERSION_PLACE: usize = 1;
/// The place of the kind in the header of a message.
const KIND_PLACE: usize = 2;
/// The place of the length in the header of a message.
const LENGTH_PLACE: usize = 3;
/// The place of the bytes of the owner key updates in a group copy, after its header and cipher suite.
const LIST_PLACE: usize = MESSAGE_HEADER_LENGTH + 2;
/// Bytes of a group copy before its first message.
const PREFIX_LENGTH: usize = LIST_PLACE + 4;
/// More fields of a later minor version.
const MORE_FIELDS: [u8; 3] = [7; 3];
/// The records of a new device that has taken a group copy without owner key updates.
const TAKEN: [(RecordKind, u32); 5] = [
    (RecordKind::DeviceKey, 0),
    (RecordKind::BootCountAndSeed, 0),
    (RecordKind::Group, 0),
    (RecordKind::FullGroupState, 0),
    (RecordKind::RecoveryKeyProof, 0),
];

/// Gives `core` the group copy `copy` in parts of `part` bytes with the public recovery key `next`.
pub(super) fn give_copy(core: &mut Core<'_>, copy: &[u8], next: &[u8], part: usize) -> Result<(), Status> {
    let length = u64::try_from(copy.len()).unwrap();
    let mut offset = 0_u64;
    for bytes in copy.chunks(part.min(copy.len())) {
        core.take_group_copy(START, length, offset, bytes, next)?;
        offset = offset.checked_add(u64::try_from(bytes.len()).unwrap()).unwrap();
    }
    Ok(())
}

/// `copy` with `length` as the length of its content.
fn with_length(mut copy: Vec<u8>, content: usize) -> Vec<u8> {
    let length = u32::try_from(content).unwrap().to_be_bytes();
    copy[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length);
    copy
}

/// The number of four bytes at `place` of `copy`.
fn number_at(copy: &[u8], place: usize) -> usize {
    let bytes = copy[place..].first_chunk().unwrap();
    usize::try_from(u32::from_be_bytes(*bytes)).unwrap()
}

/// The place after the message at `place` of `copy`.
fn after_message(copy: &[u8], place: usize) -> usize {
    let content = number_at(copy, place.checked_add(LENGTH_PLACE).unwrap());
    place.checked_add(MESSAGE_HEADER_LENGTH).unwrap().checked_add(content).unwrap()
}

/// `copy` with `more` added to the number of four bytes at `place`.
fn with_more(mut copy: Vec<u8>, place: usize, more: usize) -> Vec<u8> {
    let number = u32::try_from(number_at(&copy, place).checked_add(more).unwrap()).unwrap();
    copy[place..].first_chunk_mut().map(|bytes| *bytes = number.to_be_bytes()).unwrap();
    copy
}

/// `copy` with `more` bytes at the end of its message at `place`, in every length around them but that of
/// the list of owner key updates.
fn with_longer_message(copy: &[u8], place: usize, more: usize) -> Vec<u8> {
    let (before, after) = copy.split_at(after_message(copy, place));
    let longer = [before, &vec![0; more], after].concat();
    with_more(with_more(longer, place.checked_add(LENGTH_PLACE).unwrap(), more), LENGTH_PLACE, more)
}

/// `copy` with a later minor version in the header at `place`.
fn with_later_minor_version(mut copy: Vec<u8>, place: usize) -> Vec<u8> {
    let minor_version = &mut copy[place.checked_add(MINOR_VERSION_PLACE).unwrap()];
    *minor_version = minor_version.checked_add(1).unwrap();
    copy
}

/// `copy` without the first of its owner key updates, which nothing signs as one of the copy.
fn without_first_update(copy: &[u8]) -> Vec<u8> {
    let end = after_message(copy, PREFIX_LENGTH);
    let first = end.checked_sub(PREFIX_LENGTH).unwrap();
    let list = u32::try_from(number_at(copy, LIST_PLACE).checked_sub(first).unwrap()).unwrap().to_be_bytes();
    let rest = &copy[end..];
    let shorter = [&copy[..LIST_PLACE], &list, rest].concat();
    let content = shorter.len().checked_sub(MESSAGE_HEADER_LENGTH).unwrap();
    with_length(shorter, content)
}

/// The places of the headers of the messages of a group copy; its own is at its start.
struct CopyHeaders {
    owner_key_updates: Vec<usize>,
    full_group_state: usize,
    group_state: usize,
    owner_key_confirmation: usize,
    display_names: usize,
    recovery_key_proof: usize,
}

impl CopyHeaders {
    /// Those of `copy`.
    fn of(copy: &[u8]) -> Self {
        let full_group_state = PREFIX_LENGTH.checked_add(number_at(copy, LIST_PLACE)).unwrap();
        let mut owner_key_updates = Vec::new();
        let mut place = PREFIX_LENGTH;
        while place < full_group_state {
            owner_key_updates.push(place);
            place = after_message(copy, place);
        }
        assert_eq!(place, full_group_state);
        // The owner key confirmation is the first field of the group state, which is the first of the
        // full group state; the display names follow the list of lines (format 6.1, 6.4).
        let group_state = full_group_state.checked_add(MESSAGE_HEADER_LENGTH).unwrap();
        let lines = after_message(copy, group_state);
        let display_names = lines.checked_add(LIST_LENGTH).unwrap().checked_add(number_at(copy, lines)).unwrap();
        let recovery_key_proof = after_message(copy, full_group_state);
        assert_eq!(after_message(copy, display_names), recovery_key_proof);
        assert_eq!(after_message(copy, recovery_key_proof), copy.len());
        Self {
            owner_key_updates,
            full_group_state,
            group_state,
            owner_key_confirmation: group_state.checked_add(MESSAGE_HEADER_LENGTH).unwrap(),
            display_names,
            recovery_key_proof,
        }
    }

    /// Those of the messages that have no signature of their own, and whose header none covers: the copy,
    /// the full group state and the display names (format 6.3, 6.4, 11.5).
    fn unsigned(&self) -> [usize; 3] {
        [0, self.full_group_state, self.display_names]
    }

    /// The places of the minor versions that no signature covers: a later one alone is no reason to refuse
    /// the copy (format 3.3).
    fn unsigned_minor_versions(&self) -> [usize; 3] {
        self.unsigned().map(|place| place.checked_add(MINOR_VERSION_PLACE).unwrap())
    }

    /// Every byte of every header.
    fn bytes(&self) -> Vec<usize> {
        let signed = [self.group_state, self.owner_key_confirmation, self.recovery_key_proof];
        let headers = self.unsigned().into_iter().chain(signed).chain(self.owner_key_updates.iter().copied());
        headers.flat_map(|place| place..place.checked_add(MESSAGE_HEADER_LENGTH).unwrap()).collect()
    }
}

/// `copy` with more fields at the end of its unsigned message at `place`, in the length of every message
/// around them.
fn with_tail(copy: &[u8], headers: &CopyHeaders, place: usize) -> Vec<u8> {
    let more = MORE_FIELDS.len();
    let (before, after) = copy.split_at(after_message(copy, place));
    let mut longer = [before, &MORE_FIELDS, after].concat();
    let around = [0, headers.full_group_state, headers.display_names];
    for outer in around.into_iter().filter(|outer| *outer <= place) {
        longer = with_more(longer, outer.checked_add(LENGTH_PLACE).unwrap(), more);
    }
    longer
}

/// The group state of the copy that `core` holds, as it shows it: its number, the name of the group, and
/// of each line the key reference, the display name and whether it is the host.
type CopiedState = (Option<Number>, Vec<u8>, Vec<(Vec<u8>, Vec<u8>, bool)>);

/// What `core` shows of the copy it holds.
fn copied_state(core: &Core<'_>) -> CopiedState {
    let state = core.whole_group_state(GroupStateSource::Copy).unwrap();
    let lines = (0..state.line_count).map(|index| {
        let line = core.whole_group_state_line(GroupStateSource::Copy, index).unwrap();
        (line.device.as_bytes().to_vec(), line.display_name.to_vec(), line.is_host)
    });
    (state.group_state_number, state.group_name.to_vec(), lines.collect())
}

/// The records that only a host has.
const OF_A_HOST: [RecordKind; 8] = [
    RecordKind::HostedGroup,
    RecordKind::ApprovedChange,
    RecordKind::OwnerKeyUpdate,
    RecordKind::OldestKeptEpoch,
    RecordKind::GroupStateCertificate,
    RecordKind::FullGroupState,
    RecordKind::RecoveryKeyProof,
    RecordKind::AdmissionRequest,
];

/// The rule by which `core` refused the copy it was given last.
fn refused_by(core: &Core<'_>) -> Rule {
    core.last_error().unwrap().rule
}

/// The devices of a group whose host has approved a group state after `updates` owner key updates and then
/// `further` more, with their storages; what the application saved last is with the host's.
fn devices_with_copy<'m>(
    memories: &'m mut [Memory],
    config: Config,
    keys: &OwnerKeys,
    [updates, further]: [usize; 2],
) -> (Vec<Node<'m>>, Vec<Storage>, TestGroup) {
    let (mut nodes, mut storages, group) = started_devices(memories, config);
    let mut after = 0;
    let mut move_on = |nodes: &mut [Node<'_>], storages: &mut [Storage]| {
        update(&mut nodes[HOST], keys, after);
        storages[HOST].store_all(&mut nodes[HOST]);
        after = after.checked_add(1).unwrap();
        settle_stored(nodes, storages);
    };
    (0..updates).for_each(|_| move_on(&mut nodes, &mut storages));
    approve_state(&mut nodes[HOST], &mut storages[HOST], keys);
    settle_stored(&mut nodes, &mut storages);
    (0..further).for_each(|_| move_on(&mut nodes, &mut storages));
    (nodes, storages, group)
}

/// The group copy saved last with `storage`.
pub(super) fn copy_of(storage: &Storage) -> Vec<u8> {
    storage.copy.clone().unwrap()
}

#[test]
fn a_new_device_takes_a_copy_in_any_parts_and_is_a_host_without_a_group_state() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    for part in PARTS {
        let mut memory = Memory::new(&config, 0);
        let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
        give_copy(&mut node.core, &copy, keys.next(0), part).unwrap();
        assert_eq!(node.core.state().role, Role::Outside);
        let written = [RecordKind::FullGroupState, RecordKind::RecoveryKeyProof, RecordKind::Group];
        assert_eq!(storage.store_all(&mut node), written.map(|kind| (kind, 0, false)));
        assert_eq!(storage.kept(), TAKEN);
        let state = node.core.state();
        assert_eq!(
            (state.role, state.epoch, state.group_state_number),
            (Role::HostWithoutGroupState, TEST_EPOCH, None)
        );
        assert!(node.event_kinds().is_empty());
        // Until the owner key is updated on it, it begins no draft; it takes no other copy.
        assert_eq!(node.core.draft_begin(), Err(Status::WrongState));
        assert_eq!(give_copy(&mut node.core, &copy, keys.next(0), part), Err(Status::WrongState));
        // It holds no session, and takes nothing from the network.
        assert!(poll_message(&mut node.core).is_none());
        assert_eq!(node.core.start_session(START), Err(Status::WrongState));
    }
}

#[test]
fn a_new_device_becomes_the_host_and_the_former_one_is_removed() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut restarted = Memory::new(&config, 0);
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    let (mut new_host, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new_host.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new_host);
    update(&mut new_host, &keys, 0);
    storage.store_all(&mut new_host);
    let state = new_host.core.state();
    assert_eq!((state.role, state.epoch), (Role::HostWithoutGroupState, NEXT_EPOCH));
    assert_eq!(new_host.event_kinds(), [EVENT_KIND_EPOCH_CHANGED]);
    assert!(poll_message(&mut new_host.core).is_none(), "it sends nothing of the update");

    // The draft begins as the group state of the copy, which does not name the device.
    let former = nodes[HOST].device();
    new_host.core.draft_begin().unwrap();
    assert_eq!(new_host.core.draft_find_member(former.as_bytes()), Ok(HOST_LINE));
    assert_eq!(
        new_host.core.approve_draft(START, &keys.owner_of(&new_host.core)),
        Err(Status::WrongState),
        "it has no line of the device"
    );
    let line = new_host.core.draft_add_member(None, NEW_NAME).unwrap();
    new_host.core.draft_remove_member(former.as_bytes()).unwrap();
    let own = new_host.device();
    assert_eq!(new_host.core.draft_find_member(own.as_bytes()), Ok(LineIndex::of(line.get().checked_sub(1).unwrap())));
    approve_drafted(&mut new_host, &mut storage, &keys);
    let state = new_host.core.state();
    assert_eq!(
        (state.role, state.epoch, state.group_state_number),
        (Role::Host, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER))
    );

    nodes.push(new_host);
    storages.push(storage);
    settle_stored(&mut nodes, &mut storages);
    for node in [FIRST, SECOND, NEW_DEVICE] {
        let state = nodes[node].core.state();
        assert_eq!(
            (state.epoch, state.group_state_number, state.ready),
            (NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER), true)
        );
    }
    // The former host learns of it once it announces a session. Meanwhile its group owner approved another
    // group state on it, whose copy is not saved yet.
    nodes[HOST] = storages[HOST].start(&mut restarted, config);
    storages[HOST].store_all(&mut nodes[HOST]);
    nodes[HOST].core.draft_begin().unwrap();
    let owner_key = keys.owner_of(&nodes[HOST].core);
    nodes[HOST].core.approve_draft(START, &owner_key).unwrap();
    assert_eq!(keys.answer(&mut nodes[HOST].core).len(), 1);
    assert_eq!(storages[HOST].store_next(&mut nodes[HOST].core), Some((RecordKind::ApprovedChange, ONLY_INDEX, false)));
    let copy = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(copy.kind, RecordKind::GroupCopy);
    settle_stored(&mut nodes, &mut storages);
    let state = nodes[HOST].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::Removed));
    // It keeps none of the records of a host (C.3, host, `host_line`).
    let left = storages[HOST].kept().into_iter().filter(|(kind, _)| OF_A_HOST.contains(kind)).collect::<Vec<_>>();
    assert_eq!(left, []);
}

#[test]
fn a_group_member_becomes_the_host_and_the_former_one_a_group_member() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    nodes[FIRST].event_kinds();
    give_copy(&mut nodes[FIRST].core, &copy, keys.next(0), copy.len()).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    // It goes on as the group member it is, with its session.
    let state = nodes[FIRST].core.state();
    assert_eq!(
        (state.role, state.epoch, state.group_state_number, state.ready),
        (Role::Member, TEST_EPOCH, Some(LATER), true)
    );
    assert!(nodes[FIRST].event_kinds().is_empty());
    assert_eq!(nodes[FIRST].core.draft_begin(), Err(Status::WrongState));
    // A later group state of the epoch changes nothing of the copy.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    bring_up(&mut nodes, &mut storages);
    assert_eq!(nodes[FIRST].core.state().group_state_number, Some(LATER.plus(1)));
    assert!(storages[FIRST].has(RecordKind::FullGroupState));
    let holds_a_member_group = |node: &Node<'_>| {
        let areas = &node.core.areas;
        [&*areas.group_state, &*areas.own_line, &*areas.host_line].map(|area| area.iter().any(|byte| *byte != 0))
    };
    assert_eq!(holds_a_member_group(&nodes[FIRST]), [true; 3]);

    update(&mut nodes[FIRST], &keys, 0);
    storages[FIRST].store_all(&mut nodes[FIRST]);
    // What it held as a group member is erased, in memory as in the records.
    assert_eq!(holds_a_member_group(&nodes[FIRST]), [false; 3]);
    let state = nodes[FIRST].core.state();
    assert_eq!((state.role, state.epoch, state.peer_count), (Role::HostWithoutGroupState, NEXT_EPOCH, 0));
    for kind in [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState, RecordKind::CertificateNumber] {
        assert!(!storages[FIRST].has(kind), "{kind:?}");
    }
    approve_state(&mut nodes[FIRST], &mut storages[FIRST], &keys);
    settle_stored(&mut nodes, &mut storages);
    for (node, role) in [(FIRST, Role::Host), (SECOND, Role::Member), (HOST, Role::Member)] {
        let state = nodes[node].core.state();
        assert_eq!((state.role, state.epoch), (role, NEXT_EPOCH));
        assert_eq!((state.group_state_number, state.ready), (Some(FIRST_GROUP_STATE_NUMBER), true));
    }
    // The former host keeps nothing of what it managed the group with.
    for kind in [RecordKind::FullGroupState, RecordKind::RecoveryKeyProof, RecordKind::GroupStateCertificate] {
        assert!(!storages[HOST].has(kind), "{kind:?}");
    }
    assert_eq!(nodes[HOST].core.draft_begin(), Err(Status::NotHost));
}

#[test]
fn a_copy_whose_updates_lead_on_moves_a_member_and_is_kept() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    member_starts(&mut nodes[FIRST], &mut storages[FIRST], &group, LineIndex::at(FIRST).unwrap());
    host_starts(&mut nodes[HOST], &mut storages[HOST], &group);
    let host = &mut nodes[HOST];
    update(host, &keys, 0);
    storages[HOST].store_all(host);
    approve_state(host, &mut storages[HOST], &keys);
    update(host, &keys, 1);
    storages[HOST].store_all(host);
    let copy = copy_of(&storages[HOST]);
    let read = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
    assert_eq!(read.owner_key_updates.iter().count(), 2);

    // A new device takes every update of it.
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new.core, &copy, keys.next(2), copy.len()).unwrap();
    storage.store_all(&mut new);
    assert_eq!((new.core.state().role, new.core.state().epoch), (Role::HostWithoutGroupState, THIRD_EPOCH));
    let kept = |storage: &Storage| {
        let updates = storage.kept().into_iter().filter(|(kind, _)| *kind == RecordKind::OwnerKeyUpdate);
        updates.map(|(_, epoch)| epoch).collect::<Vec<_>>()
    };
    assert_eq!(kept(&storage), [TEST_EPOCH, NEXT_EPOCH].map(u32::from));

    // A member two epochs behind moves to the last one, with the group state it holds.
    let (late, late_storage) = (&mut nodes[FIRST], &mut storages[FIRST]);
    late.event_kinds();
    give_copy(&mut late.core, &copy, keys.next(2), copy.len()).unwrap();
    assert_eq!(late.core.state().epoch, TEST_EPOCH);
    late_storage.store_all(late);
    let state = late.core.state();
    // The later group state of the copy names it, but it holds that only for its draft.
    assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, THIRD_EPOCH, Some(EARLIER)));
    // It took each of the two updates, and began one session, in the last epoch.
    late.take_events();
    let epochs = late.events.drain(..).filter_map(|event| match event {
        Event::EpochChanged { epoch, group_state_number, role, .. } => Some((epoch, group_state_number, role)),
        Event::SessionStarted => None,
        other => panic!("{other:?}"),
    });
    let taken = [NEXT_EPOCH, THIRD_EPOCH].map(|epoch| (epoch, Some(EARLIER), Role::Member));
    assert_eq!(epochs.collect::<Vec<_>>(), taken);
    assert_eq!(kept(late_storage), kept(&storage));
    // It still becomes the host from it, also after a restart.
    let mut restarted = Memory::new(&config, 0);
    let mut late = late_storage.start(&mut restarted, config);
    late_storage.store_all(&mut late);
    update(&mut late, &keys, 2);
    late_storage.store_all(&mut late);
    approve_state(&mut late, late_storage, &keys);
    assert_eq!(late.core.state().role, Role::Host);
}

#[test]
fn the_state_shows_the_epoch_of_each_event_while_a_copy_moves_a_member_through_several() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    member_starts(&mut nodes[FIRST], &mut storages[FIRST], &group, LineIndex::at(FIRST).unwrap());
    host_starts(&mut nodes[HOST], &mut storages[HOST], &group);
    let host = &mut nodes[HOST];
    update(host, &keys, 0);
    storages[HOST].store_all(host);
    approve_state(host, &mut storages[HOST], &keys);
    update(host, &keys, 1);
    storages[HOST].store_all(host);
    let copy = copy_of(&storages[HOST]);
    // The table of events of a group member two epochs behind is full, so it reports the epochs one at a
    // time, as the application takes its events.
    let (late, late_storage) = (&mut nodes[FIRST], &mut storages[FIRST]);
    late.event_kinds();
    fill_events(&mut late.core);
    give_copy(&mut late.core, &copy, keys.next(2), copy.len()).unwrap();
    let taken = [NEXT_EPOCH, THIRD_EPOCH].map(|epoch| (epoch, Some(EARLIER), Role::Member));
    assert_eq!(epochs_reported(late, late_storage), taken);
}

/// The epoch, the group state number and the role of each `CPB_EVENT_EPOCH_CHANGED` of `node`, whose table
/// of events is full as it takes a group copy, while the application writes its records and takes its
/// events. The state of the core shows each epoch from its event on.
pub(super) fn epochs_reported(node: &mut Node<'_>, storage: &mut Storage) -> Vec<(u16, Option<Number>, Role)> {
    let mut shown = Vec::new();
    let mut reported = Vec::new();
    let mut rounds = Rounds::default();
    loop {
        rounds.begin();
        let written = core::iter::from_fn(|| storage.store_next(&mut node.core)).count();
        let taken = shown.len();
        while let Some((event, state_version)) = node.core.poll_event().unwrap() {
            let state = node.core.state();
            shown.push((state.state_version, state.epoch));
            if let Event::EpochChanged { epoch, group_state_number, role, .. } = event {
                reported.push((state_version, (epoch, group_state_number, role)));
            }
        }
        if written == 0 && shown.len() == taken {
            break;
        }
    }
    // The state of a version is the one after the event of that version (`api.md` 5.3).
    for (state_version, (epoch, ..)) in &reported {
        let epochs = shown.iter().filter(|(version, _)| version == state_version).map(|(_, epoch)| *epoch);
        assert!(epochs.clone().all(|shown| shown == *epoch), "{epoch}: {:?}", epochs.collect::<Vec<_>>());
    }
    reported.into_iter().map(|(_, taken)| taken).collect()
}

#[test]
fn the_group_owner_begins_no_change_from_a_group_that_a_copy_taken_is_about_to_replace() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    member_starts(&mut nodes[FIRST], &mut storages[FIRST], &group, LineIndex::at(FIRST).unwrap());
    host_starts(&mut nodes[HOST], &mut storages[HOST], &group);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let copy = copy_of(&storages[HOST]);
    // Every record of the copy is written, and the move into its epoch waits for room in the table of events.
    let (late, late_storage) = (&mut nodes[FIRST], &mut storages[FIRST]);
    late.event_kinds();
    fill_events(&mut late.core);
    give_copy(&mut late.core, &copy, keys.next(1), copy.len()).unwrap();
    while late_storage.store_next(&mut late.core).is_some() {}
    assert_eq!(late.core.state().epoch, TEST_EPOCH);
    // The recovery key of the Group it still holds signs nothing more: that Group is left behind.
    assert_eq!(late.core.update_owner_key(START, keys.next(0), keys.next(1)), Err(Status::WrongState));
    assert_eq!(late.core.sign_group_closure(keys.next(0)), Err(Status::WrongState));
    late.take_events();
    assert_eq!(late.core.state().epoch, NEXT_EPOCH);
    // In the epoch of the copy the group owner makes the update that follows.
    late_storage.store_all(late);
    update(late, &keys, 1);
}

#[test]
fn a_part_out_of_order_or_of_another_copy_is_refused_and_the_copy_goes_on() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    let core = &mut node.core;
    let length = u64::try_from(copy.len()).unwrap();
    let (first, rest) = copy.split_at(FIRST_PART);
    let place = u64::try_from(FIRST_PART).unwrap();
    let (next, short) = (keys.next(0), keys.next(0).split_last().unwrap().1);
    assert_eq!(core.take_group_copy(START, length, place, rest, next), Err(Status::InvalidArgument), "no first part");
    assert_eq!(core.take_group_copy(START, length, 0, first, short), Err(Status::InvalidArgument));
    core.take_group_copy(START, length, 0, first, next).unwrap();
    let mut refused = |length, offset, bytes: &[u8], key: &[u8]| {
        assert_eq!(core.take_group_copy(START, length, offset, bytes, key), Err(Status::InvalidArgument));
    };
    refused(length, place + 1, &rest[1..], next);
    refused(length, place - 1, rest, next);
    refused(length + 1, place, rest, next);
    refused(length, place, rest, keys.next(1));
    refused(length, place, &[rest, &[0]].concat(), next);
    refused(length, u64::MAX, rest, next);
    core.take_group_copy(START, length, place, &[], next).unwrap();
    core.take_group_copy(START, length, place, rest, next).unwrap();
    storage.store_all(&mut node);
    assert_eq!(node.core.state().role, Role::HostWithoutGroupState);

    // A first part begins anew, and the devices of the group that host it take none.
    let mut memory = Memory::new(&config, 0);
    let (mut node, _) = new_device(&mut memory, config, NEW_DEVICE);
    node.core.take_group_copy(START, length + 1, 0, first, keys.next(1)).unwrap();
    give_copy(&mut node.core, &copy, next, copy.len()).unwrap();
    assert_eq!(give_copy(&mut nodes[HOST].core, &copy, next, copy.len()), Err(Status::WrongState));
}

#[test]
fn a_changed_copy_is_refused_whole() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [1, 1]);
    let copy = copy_of(&storages[HOST]);
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    let next = keys.next(2);
    let changed = |place: usize| {
        let mut copy = copy.clone();
        copy[place] ^= CHANGED;
        copy
    };
    // Every byte of the header of every message in it, and bytes all through it. A later minor version of
    // a message that no signature covers is no change the device refuses: those have a test of their own.
    let headers = CopyHeaders::of(&copy);
    assert_eq!(headers.owner_key_updates.len(), UPDATES_IN_A_ROW);
    let skipped = headers.unsigned_minor_versions();
    let places = headers.bytes().into_iter().chain((0..copy.len()).step_by(STRIDE));
    let places = places.filter(|place| !skipped.contains(place));
    let ends = [copy.len() - 1, copy.len() / 2, 0];
    let shorter = ends.map(|length| copy[..length].to_vec());
    let longer = [[copy.as_slice(), &[0]].concat()];
    let wrong = places.map(changed).chain(shorter).chain(longer).filter(|bytes| !bytes.is_empty());
    for bytes in wrong {
        for (core, part) in [(&mut new.core, FIRST_PART), (&mut nodes[FIRST].core, bytes.len())] {
            let before = core.state();
            assert_eq!(give_copy(core, &bytes, next, part), Err(Status::Discarded));
            assert_ne!(refused_by(core), Rule::None);
            assert_eq!(core.state(), before);
            assert!(poll_record(core).is_none());
        }
    }
    // An empty one, and one with the recovery key of another epoch.
    assert_eq!(new.core.take_group_copy(START, 0, 0, &[], next), Err(Status::Discarded));
    assert_eq!(give_copy(&mut new.core, &copy, keys.next(1), copy.len()), Err(Status::Discarded));
    assert_eq!(refused_by(&new.core), Rule::RecoveryKey);
    for (node, storage) in [(&mut new, &mut storage), (&mut nodes[FIRST], &mut storages[FIRST])] {
        give_copy(&mut node.core, &copy, next, copy.len()).unwrap();
        storage.store_all(node);
        assert_eq!(node.core.state().epoch, THIRD_EPOCH);
        assert!(storage.has(RecordKind::RecoveryKeyProof));
    }
}

#[test]
fn an_unsigned_message_of_a_copy_may_have_a_later_minor_version() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [1, 1]);
    let copy = copy_of(&storages[HOST]);
    let next = keys.next(2);
    let headers = CopyHeaders::of(&copy);
    // What a new device is, keeps and shows once it has taken `bytes`, or the rule by which it refuses them.
    let taken_by_new = |bytes: &[u8]| {
        let mut memory = Memory::new(&config, 0);
        let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
        if give_copy(&mut node.core, bytes, next, FIRST_PART) != Ok(()) {
            assert!(poll_record(&mut node.core).is_none());
            return Err(refused_by(&node.core));
        }
        storage.store_all(&mut node);
        Ok((node.core.state(), storage.kept(), copied_state(&node.core)))
    };
    // What a group member is and shows once it has taken `bytes` in place of the copy it held before.
    let mut taken_by_member = |bytes: &[u8]| {
        let member = &mut nodes[FIRST];
        give_copy(&mut member.core, bytes, next, bytes.len()).unwrap();
        storages[FIRST].store_all(member);
        let state = member.core.state();
        ((state.role, state.epoch, state.group_state_number), copied_state(&member.core))
    };
    let unchanged = taken_by_new(&copy).unwrap();
    assert_eq!((unchanged.0.role, unchanged.0.epoch), (Role::HostWithoutGroupState, THIRD_EPOCH));
    let unchanged_on_member = taken_by_member(&copy);
    assert_eq!(unchanged_on_member.0.0, Role::Member);
    for place in headers.unsigned() {
        // A later minor version, without more fields and with them: the device is, keeps and shows what it
        // does after the copy as it was made (format 3.3).
        let later = with_later_minor_version(copy.clone(), place);
        let longer = with_tail(&copy, &headers, place);
        let later_and_longer = with_later_minor_version(longer.clone(), place);
        for bytes in [&later, &later_and_longer] {
            assert_eq!(taken_by_new(bytes), Ok(unchanged.clone()), "{place}");
            assert_eq!(taken_by_member(bytes), unchanged_on_member, "{place}");
        }
        // Its own minor version has no more fields.
        assert_eq!(taken_by_new(&longer), Err(Rule::Malformed), "{place}");
        // Another major version is refused, whatever the minor one.
        for major_version in [NO_MAJOR_VERSION, OWN_MAJOR_VERSION + 1] {
            for mut other in [copy.clone(), later.clone()] {
                other[place] = major_version;
                assert_eq!(taken_by_new(&other), Err(Rule::MajorVersion), "{place}");
            }
        }
    }
    // A signature covers the minor version of every other message of the copy.
    let signed = [headers.group_state, headers.owner_key_confirmation, headers.recovery_key_proof];
    for place in signed.into_iter().chain(headers.owner_key_updates.iter().copied()) {
        let later = with_later_minor_version(copy.clone(), place);
        assert_eq!(taken_by_new(&later), Err(Rule::Signature), "{place}");
    }
}

#[test]
fn a_copy_beyond_the_limits_of_the_device_or_without_its_line_is_refused() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 1]);
    let copy = copy_of(&storages[HOST]);
    let fewer =
        [Limits { max_hosted_members: 0, ..managing_limits() }, Limits { max_hosted_members: 2, ..managing_limits() }];
    for limits in fewer {
        let config = config_with(limits, KeyLocation::InLibrary);
        let mut memory = Memory::new(&config, 0);
        let (mut node, _) = new_device(&mut memory, config, NEW_DEVICE);
        assert_eq!(give_copy(&mut node.core, &copy, keys.next(1), copy.len()), Err(Status::Capacity), "{limits:?}");
        assert!(poll_record(&mut node.core).is_none());
    }
    // The limits of the device come before the signature of the group state and after the links to it.
    let signature = after_message(&copy, CopyHeaders::of(&copy).group_state).checked_sub(1).unwrap();
    let update = after_message(&copy, PREFIX_LENGTH).checked_sub(1).unwrap();
    let changed = |place: usize| {
        let mut changed = copy.clone();
        changed[place] ^= CHANGED;
        changed
    };
    let limits = Limits { max_hosted_members: u32::from(HOST_LINE.get()), ..managing_limits() };
    refusal_of(&changed(signature), keys.next(1), limits, Status::Capacity);
    assert_eq!(refusal_of(&changed(update), keys.next(1), limits, Status::Discarded), Rule::Signature);
    // So they do where the group state is too long to be held whole.
    let state = CopyHeaders::of(&copy).full_group_state;
    let longest = super::host::longest_full_group_state_taken(first_suite(), HOST_LINE.get());
    let longer = with_longer_message(&changed(update), state, longest);
    assert_eq!(refusal_of(&longer, keys.next(1), limits, Status::Discarded), Rule::Signature);
    // A later group state without a line of the device: the group owner removed it.
    let removed = nodes[FIRST].device();
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    host.core.draft_remove_member(removed.as_bytes()).unwrap();
    approve_drafted(host, &mut storages[HOST], &keys);
    let copy = copy_of(&storages[HOST]);
    assert_eq!(give_copy(&mut nodes[FIRST].core, &copy, keys.next(1), copy.len()), Err(Status::Discarded));
    assert_eq!(refused_by(&nodes[FIRST].core), Rule::LineNotHeld);
}

#[test]
fn a_later_copy_replaces_the_one_before_and_an_update_from_the_network_ends_it() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [1, 0]);
    let copy = copy_of(&storages[HOST]);
    give_copy(&mut nodes[FIRST].core, &copy, keys.next(1), copy.len()).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    let with_copy = storages[FIRST].kept();
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let later = copy_of(&storages[HOST]);
    give_copy(&mut nodes[FIRST].core, &later, keys.next(1), later.len()).unwrap();
    let written = storages[FIRST].store_all(&mut nodes[FIRST]);
    // What is left of the one before is deleted first.
    let deleted = |kind| written.iter().position(|(one, _, deleted)| *one == kind && *deleted).unwrap();
    let put = |kind| written.iter().position(|(one, _, deleted)| *one == kind && !*deleted).unwrap();
    for kind in [RecordKind::FullGroupState, RecordKind::RecoveryKeyProof] {
        assert!(deleted(kind) < put(kind), "{written:?}");
    }
    assert_eq!(storages[FIRST].kept(), with_copy);
    bring_up(&mut nodes, &mut storages);

    // Another device makes the update: the copy leads nowhere any more.
    update(&mut nodes[HOST], &keys, 1);
    storages[HOST].store_all(&mut nodes[HOST]);
    settle_stored(&mut nodes, &mut storages);
    assert_eq!(nodes[FIRST].core.state().epoch, THIRD_EPOCH);
    for kind in [
        RecordKind::FullGroupState,
        RecordKind::RecoveryKeyProof,
        RecordKind::OwnerKeyUpdate,
        RecordKind::OldestKeptEpoch,
    ] {
        assert!(!storages[FIRST].has(kind), "{kind:?}");
    }
    assert_eq!(nodes[FIRST].core.draft_begin(), Err(Status::NotHost));
    assert_eq!(nodes[FIRST].core.update_owner_key(START, keys.next(2), keys.next(3)), Err(Status::NotHost));
}

/// Writes every record `core` asks for one after the other, with no other call between them.
fn store_alone(core: &mut Core<'_>, storage: &mut Storage) {
    while storage.store_next(core).is_some() {}
}

#[test]
fn a_change_is_written_whole_without_another_call_and_a_copy_refused_after_it_changes_nothing() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    // The host keeps the update made on it.
    update(&mut nodes[HOST], &keys, 0);
    store_alone(&mut nodes[HOST].core, &mut storages[HOST]);
    assert_eq!(nodes[HOST].core.state().epoch, NEXT_EPOCH);
    assert!(storages[HOST].has(RecordKind::OldestKeptEpoch));

    let copy = copy_of(&storages[HOST]);
    let next = keys.next(1);
    let mut refused = copy.clone();
    *refused.last_mut().unwrap() ^= CHANGED;
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    for (core, storage) in [(&mut nodes[FIRST].core, &mut storages[FIRST]), (&mut new.core, &mut storage)] {
        give_copy(core, &copy, next, copy.len()).unwrap();
        store_alone(core, storage);
        assert_eq!(core.state().epoch, NEXT_EPOCH);
        assert!(storage.has(RecordKind::OldestKeptEpoch));
        core.handle_timeout(START).unwrap();
        while poll_message(core).is_some() {}
        store_alone(core, storage);
        let (kept, state) = (storage.kept(), core.state());
        assert!(give_copy(core, &refused, next, copy.len()).is_err());
        assert!(poll_record(core).is_none());
        core.handle_timeout(START).unwrap();
        assert!(poll_record(core).is_none());
        assert_eq!((storage.kept(), core.state()), (kept, state));
    }
}

#[test]
fn a_loss_of_power_or_a_failed_record_leaves_a_copy_taken_or_not() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, _) = devices_with_copy(&mut memories, config, &keys, [1, 1]);
    let copy = copy_of(&storages[HOST]);
    let mut memory = Memory::new(&config, 0);
    let (_, new) = new_device(&mut memory, config, NEW_DEVICE);
    let take = |node: &mut Node<'_>| give_copy(&mut node.core, &copy, keys.next(2), copy.len()).unwrap();
    for (storage, role) in [(&new, Role::HostWithoutGroupState), (&storages[FIRST], Role::Member)] {
        let reached = lose_power_at_every_record(&config, &keys, storage, &take);
        write_every_part_of_every_set(&config, &keys, storage, &take, &reached);
        let before = &reached[0];
        let after = reached.last().unwrap();
        assert_eq!((after.0, after.1), (role, THIRD_EPOCH));
        assert!(after.3.contains(&(RecordKind::RecoveryKeyProof, 0)));
        for held in &reached {
            // What was written of a copy not taken is deleted at the next start.
            assert!(held == before || held == after, "{held:?} is neither {before:?} nor {after:?}");
        }
        let failed = fail_every_record(&config, &keys, storage, &take);
        assert!(!failed.is_empty());
        assert!(failed.iter().all(|(_, held)| held == after), "{failed:?}");
    }
}

#[test]
fn a_loss_of_power_leaves_a_group_member_as_it_was_or_a_host_without_a_group_state() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    give_copy(&mut nodes[FIRST].core, &copy, keys.next(0), copy.len()).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    let begin = |node: &mut Node<'_>| {
        node.core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &storages[FIRST], &begin);
    write_every_part_of_every_set(&config, &keys, &storages[FIRST], &begin, &reached);
    let (before, after) = (&reached[0], reached.last().unwrap());
    assert_eq!((before.0, before.1, before.2), (Role::Member, TEST_EPOCH, Some(LATER)));
    assert_eq!((after.0, after.1, after.2), (Role::HostWithoutGroupState, NEXT_EPOCH, None));
    assert!(reached.iter().skip(1).all(|held| held == after), "{reached:?}");
    let failed = fail_every_record(&config, &keys, &storages[FIRST], &begin);
    assert!(failed.iter().all(|(kind, held)| held == after || *kind == RecordKind::ApprovedChange), "{failed:?}");
}

#[test]
fn a_loss_of_power_leaves_a_host_without_a_group_state_before_an_owner_key_update_or_after_it() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    let mut memory = Memory::new(&config, 0);
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new);
    // The second update leaves an epoch that began on the device.
    for (after, epoch) in (0..UPDATES_IN_A_ROW).zip(TEST_EPOCH..) {
        let begin = |node: &mut Node<'_>| update(node, &keys, after);
        let reached = lose_power_at_every_record(&config, &keys, &storage, &begin);
        write_every_part_of_every_set(&config, &keys, &storage, &begin, &reached);
        let (before, last) = (&reached[0], reached.last().unwrap());
        let next_epoch = epoch.checked_add(1).unwrap();
        assert_eq!((before.0, before.1, before.2), (Role::HostWithoutGroupState, epoch, None));
        assert_eq!((last.0, last.1, last.2), (Role::HostWithoutGroupState, next_epoch, None));
        assert!(reached.iter().skip(1).all(|held| held == last), "{reached:?}");
        let failed = fail_every_record(&config, &keys, &storage, &begin);
        assert!(failed.iter().all(|(kind, held)| held == last || *kind == RecordKind::ApprovedChange), "{failed:?}");
        let mut memory = Memory::new(&config, 0);
        let mut node = storage.start(&mut memory, config);
        begin(&mut node);
        storage.store_all(&mut node);
    }
}

#[test]
fn a_group_closure_is_made_with_a_copy_too_and_by_a_host_without_a_group_state() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    let mut closures = Vec::new();
    for (node, storage) in [(&mut new, &mut storage), (&mut nodes[FIRST], &mut storages[FIRST])] {
        give_copy(&mut node.core, &copy, keys.next(0), copy.len()).unwrap();
        storage.store_all(node);
        node.core.sign_group_closure(keys.next(0)).unwrap();
        assert_eq!(keys.answer(&mut node.core).len(), 1);
        let closure = poll_message(&mut node.core).unwrap();
        assert_eq!(closure.destination, Destination::Application);
        closures.push(closure.bytes);
    }
    // Both are the closure of the epoch, which any device of the group takes.
    for (member, closure) in [SECOND, HOST].into_iter().zip(&closures) {
        give(&mut nodes[member].core, &anyone(), closure).unwrap();
        storages[member].store_all(&mut nodes[member]);
    }
    assert_eq!(nodes[SECOND].core.state().stop_reason, StopReason::GroupClosed);
    assert_eq!(nodes[HOST].core.draft_begin(), Err(Status::WrongState));
}

#[test]
fn a_host_that_made_the_same_update_follows_the_device_that_approved_the_first_group_state() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    // The host updates the owner key, and nothing of it is heard of: neither the update nor the copy.
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    // The group owner makes the same update on a new device from the copy before.
    let (mut new_host, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new_host.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new_host);
    update(&mut new_host, &keys, 0);
    storage.store_all(&mut new_host);
    new_host.core.draft_begin().unwrap();
    new_host.core.draft_add_member(None, NEW_NAME).unwrap();
    approve_drafted(&mut new_host, &mut storage, &keys);
    assert_eq!((nodes[HOST].core.state().role, nodes[HOST].core.state().epoch), (Role::Host, NEXT_EPOCH));
    nodes.push(new_host);
    storages.push(storage);
    settle_stored(&mut nodes, &mut storages);
    for (node, role) in [(FIRST, Role::Member), (SECOND, Role::Member), (HOST, Role::Member), (NEW_DEVICE, Role::Host)]
    {
        let state = nodes[node].core.state();
        assert_eq!((state.role, state.epoch), (role, NEXT_EPOCH), "{node}");
        assert_eq!((state.group_state_number, state.ready), (Some(FIRST_GROUP_STATE_NUMBER), true), "{node}");
    }
}

#[test]
fn a_draft_from_a_copy_has_no_more_lines_than_the_device_hosts() {
    let keys = OwnerKeys::new();
    let limits = Limits { max_hosted_members: u32::from(HOST_LINE.get()) + 1, ..managing_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (nodes, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    let (mut new_host, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new_host.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new_host);
    update(&mut new_host, &keys, 0);
    storage.store_all(&mut new_host);
    let core = &mut new_host.core;
    core.draft_begin().unwrap();
    assert_eq!(core.draft_add_member(None, NEW_NAME), Err(Status::Capacity));
    core.draft_remove_member(nodes[HOST].device().as_bytes()).unwrap();
    assert_eq!(core.draft_add_member(None, NEW_NAME), Ok(HOST_LINE));
    approve_drafted(&mut new_host, &mut storage, &keys);
    assert_eq!(new_host.core.state().role, Role::Host);
}

#[test]
fn a_copy_has_more_fields_only_in_a_later_minor_version() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = [copy_of(&storages[HOST]).as_slice(), &MORE_FIELDS].concat();
    let content = copy.len().checked_sub(MESSAGE_HEADER_LENGTH).unwrap();
    let own = with_length(copy, content);
    let later = with_later_minor_version(own.clone(), 0);
    for part in PARTS {
        let mut memory = Memory::new(&config, 0);
        let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
        assert_eq!(give_copy(&mut node.core, &own, keys.next(0), part), Err(Status::Discarded));
        assert_eq!(refused_by(&node.core), Rule::Malformed);
        give_copy(&mut node.core, &later, keys.next(0), part).unwrap();
        storage.store_all(&mut node);
        assert_eq!(node.core.state().role, Role::HostWithoutGroupState);
    }
}

#[test]
fn a_copy_is_refused_by_the_first_check_it_does_not_pass() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let alone = copy_of(&storages[HOST]);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let copy = copy_of(&storages[HOST]);
    let (mut new, _) = new_device(&mut memory, config, NEW_DEVICE);
    let places = [
        (0, Rule::MajorVersion),
        (KIND_PLACE, Rule::Malformed),
        (LENGTH_PLACE, Rule::Length),
        (LIST_PLACE - 1, Rule::CipherSuite),
        (LIST_PLACE, Rule::Malformed),
        (PREFIX_LENGTH, Rule::MajorVersion),
        (PREFIX_LENGTH + KIND_PLACE, Rule::Malformed),
        (PREFIX_LENGTH + LENGTH_PLACE, Rule::Length),
    ];
    for (place, rule) in places {
        let mut changed = copy.clone();
        changed[place] ^= CHANGED;
        for part in PARTS {
            assert_eq!(give_copy(&mut new.core, &changed, keys.next(1), part), Err(Status::Discarded), "{place}");
            assert_eq!(refused_by(&new.core), rule, "{place}");
        }
    }
    // The proof is signed with the key given, which is not the one the latest Group names.
    let crypto = suite_crypto(first_suite()).unwrap();
    let another = confirming_key_pair(crypto, THIRD_EPOCH);
    let length = super::approved::recovery_key_proof_length(first_suite());
    let without_proof = &alone[..alone.len().checked_sub(length).unwrap()];
    let signed_by_another = [without_proof, &group.recovery_key_proof_signed(&another.0)].concat();
    assert_eq!(give_copy(&mut new.core, &signed_by_another, &another.1, alone.len()), Err(Status::Discarded));
    assert_eq!(refused_by(&new.core), Rule::RecoveryKey);
    assert_eq!(new.core.last_error().unwrap().section, c"format 6.9");
    // The key given is the one the Group names, and the signature is not its.
    assert_eq!(give_copy(&mut new.core, &signed_by_another, keys.next(0), alone.len()), Err(Status::Discarded));
    assert_eq!(refused_by(&new.core), Rule::Signature);
    assert_eq!(new.core.last_error().unwrap().section, c"format 6.9");
    give_copy(&mut new.core, &alone, keys.next(0), alone.len()).unwrap();
}

/// The group copy of the group state of `group` with the encoded `updates` after it and the recovery key
/// proof `proof`; its first bytes are those of `like`.
fn copy_with(like: &[u8], group: &TestGroup, updates: &[u8], proof: &[u8]) -> Vec<u8> {
    let list = u32::try_from(updates.len()).unwrap().to_be_bytes();
    let copy = [&like[..LIST_PLACE], &list, updates, &group.full_group_state(), proof].concat();
    let content = copy.len().checked_sub(MESSAGE_HEADER_LENGTH).unwrap();
    with_length(copy, content)
}

#[test]
fn a_copy_with_a_group_that_names_its_own_confirming_key_as_its_recovery_key_is_discarded() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, group) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let like = copy_of(&storages[HOST]);
    let next = group.in_next_epoch(FIRST_GROUP_STATE_NUMBER);
    let (naming, next_naming) = (group.clone().naming_confirming_key(), next.clone().naming_confirming_key());
    // An update that leaves such a Group reveals its confirming key again, and may name another one.
    let after_naming = TestGroup { epoch: NEXT_EPOCH, ..naming.clone() }.naming_recovery_key();
    let key_after = confirming_key_pair(suite_crypto(first_suite()).unwrap(), THIRD_EPOCH);
    let proof_of = |latest: &TestGroup, private: &[u8]| latest.recovery_key_proof_signed(private);
    let copies = [
        // The Group of the group state, with no update after it.
        (copy_with(&like, &naming, &[], &proof_of(&naming, &naming.confirming_private)), &naming.confirming_public),
        // The Group that the only update leaves.
        (
            copy_with(&like, &naming, &naming.owner_key_update(&after_naming), &proof_of(&after_naming, &key_after.0)),
            &key_after.1,
        ),
        // The Group that the only update reaches.
        (
            copy_with(
                &like,
                &group,
                &group.owner_key_update(&next_naming),
                &proof_of(&next_naming, &next_naming.confirming_private),
            ),
            &next_naming.confirming_public,
        ),
    ];
    for (position, (copy, next_key)) in copies.iter().enumerate() {
        let rule = refusal_of(copy, next_key, managing_limits(), Status::Discarded);
        assert_eq!(rule, Rule::RecoveryKey, "{position}");
    }
    // Copies made so are taken if the Group names the key of the next epoch.
    let proof = proof_of(&next, &key_after.0);
    let good = copy_with(&like, &group, &group.owner_key_update(&next), &proof);
    let mut memory = Memory::new(&config, 0);
    let (mut new, _) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new.core, &good, &key_after.1, good.len()).unwrap();
}

#[test]
fn the_updates_of_a_copy_that_is_refused_are_not_kept_with_the_next_copy() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let alone = copy_of(&storages[HOST]);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    // One group member is given a copy with an update whose proof is changed: it takes nothing of it.
    let mut changed = copy_of(&storages[HOST]);
    *changed.last_mut().unwrap() ^= CHANGED;
    let member = &mut nodes[FIRST].core;
    assert_eq!(give_copy(member, &changed, keys.next(1), changed.len()), Err(Status::Discarded));
    assert_eq!(refused_by(member), Rule::Signature);
    // Both then take a copy without updates, and the same one again, which takes the place of the first:
    // they write and delete the same records.
    let kept = [FIRST, SECOND].map(|device| {
        for _ in 0..COPIES_IN_A_ROW {
            give_copy(&mut nodes[device].core, &alone, keys.next(0), alone.len()).unwrap();
            storages[device].store_all(&mut nodes[device]);
        }
        storages[device].kept()
    });
    assert_eq!(kept[0], kept[1]);
}

/// The copies that the group members of the test above take one after another.
const COPIES_IN_A_ROW: usize = 2;

/// The place of `group` in an owner key update: after its header and `cipher_suite`, as the list is in a copy.
const GROUP_PLACE: usize = LIST_PLACE;

#[test]
fn a_group_member_refuses_a_copy_by_the_first_check_it_does_not_pass_too() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    // The Group of the update is changed: its signature is not over it, and it is not the Group the group
    // member holds either. The signature is checked first (format 11.5, checks 2 and 5).
    let mut changed = copy_of(&storages[HOST]);
    changed[PREFIX_LENGTH + GROUP_PLACE] ^= CHANGED;
    let (mut new, _) = new_device(&mut memory, config, NEW_DEVICE);
    for core in [&mut new.core, &mut nodes[FIRST].core] {
        assert_eq!(give_copy(core, &changed, keys.next(1), changed.len()), Err(Status::Discarded));
        assert_eq!(refused_by(core), Rule::Signature);
    }
}

/// Gives a new device whose limits are `limits` the copy `copy` in any parts: it takes nothing of it and
/// returns `status`; the rule it names.
fn refusal_of(copy: &[u8], next: &[u8], limits: Limits, status: Status) -> Rule {
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, 0);
    let (mut node, _) = new_device(&mut memory, config, NEW_DEVICE);
    let rules = PARTS.map(|part| {
        assert_eq!(give_copy(&mut node.core, copy, next, part), Err(status), "{part}");
        assert!(poll_record(&mut node.core).is_none());
        refused_by(&node.core)
    });
    assert!(rules.iter().all(|rule| *rule == rules[0]), "{rules:?}");
    rules[0]
}

#[test]
fn a_copy_with_a_message_longer_than_its_place_or_its_fields_is_discarded() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let copy = copy_of(&storages[HOST]);
    let more = MORE_FIELDS.len();
    let state = after_message(&copy, PREFIX_LENGTH);
    let proof = after_message(&copy, state);
    assert_eq!(after_message(&copy, proof), copy.len());
    let refusal = |copy: &[u8]| refusal_of(copy, keys.next(1), managing_limits(), Status::Discarded);
    // Past the end of the copy, also by one byte and by all that a length can say.
    let everything = usize::try_from(u32::MAX).unwrap();
    for place in [state, proof].map(|place| place.checked_add(LENGTH_PLACE).unwrap()) {
        let left = everything.checked_sub(number_at(&copy, place)).unwrap();
        for longer in [copy.len(), left] {
            assert_eq!(refusal(&with_more(copy.clone(), place, longer)), Rule::Length, "{place}");
        }
    }
    assert_eq!(refusal(&with_more(copy.clone(), proof.checked_add(LENGTH_PLACE).unwrap(), 1)), Rule::Length);
    // Past the end of the list of owner key updates, though not of the copy.
    assert_eq!(refusal(&with_longer_message(&copy, PREFIX_LENGTH, more)), Rule::Length);
    // Bytes after the last field, with room for them.
    let longer_update = with_more(with_longer_message(&copy, PREFIX_LENGTH, more), LIST_PLACE, more);
    assert_eq!(refusal(&longer_update), Rule::Malformed);
    assert_eq!(refusal(&with_longer_message(&copy, proof, more)), Rule::Malformed);
    let longest = super::host::longest_full_group_state_taken(first_suite(), HOST_LINE.get().checked_add(1).unwrap());
    let longer_state = with_longer_message(&copy, state, longest);
    assert_eq!(refusal(&with_longer_message(&copy, state, more)), Rule::Malformed);
    let limits = |lines: u16| Limits { max_hosted_members: u32::from(lines), ..managing_limits() };
    let hosts_all = limits(HOST_LINE.get().checked_add(1).unwrap());
    assert_eq!(refusal_of(&longer_state, keys.next(1), hosts_all, Status::Discarded), Rule::Malformed);
    // With more lines than the device hosts it is beyond its limits, whatever follows them.
    refusal_of(&longer_state, keys.next(1), limits(HOST_LINE.get()), Status::Capacity);
    // No later minor version adds as many fields as these.
    let too_many = MAX_TAIL_LENGTH.checked_add(1).unwrap();
    let too_long_update = with_more(with_longer_message(&copy, PREFIX_LENGTH, too_many), LIST_PLACE, too_many);
    let group_state = state.checked_add(MESSAGE_HEADER_LENGTH).unwrap();
    for (longer, place) in [
        (&too_long_update, PREFIX_LENGTH),
        (&longer_state, state),
        (&longer_state, group_state),
        // The owner key confirmation, the first field of the group state.
        (&longer_state, group_state.checked_add(MESSAGE_HEADER_LENGTH).unwrap()),
        (&with_longer_message(&copy, proof, too_many), proof),
    ] {
        let later = with_later_minor_version(longer.clone(), place);
        refusal_of(&later, keys.next(1), hosts_all, Status::Capacity);
    }
    // The group state in it is read as far as its header and its lines.
    let of_another_kind = longer_state[state.checked_add(KIND_PLACE).unwrap()];
    for (place, value, rule) in
        [(0, NO_MAJOR_VERSION, Rule::MajorVersion), (KIND_PLACE, of_another_kind, Rule::Malformed)]
    {
        let mut changed = longer_state.clone();
        let byte = &mut changed[group_state.checked_add(place).unwrap()];
        assert_ne!(*byte, value);
        *byte = value;
        // What stands where its number of lines would says nothing then.
        for limits in [hosts_all, limits(HOST_LINE.get())] {
            assert_eq!(refusal_of(&changed, keys.next(1), limits, Status::Discarded), rule);
        }
    }
}

#[test]
fn a_full_group_state_too_long_for_the_device_is_refused_by_what_its_messages_break() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    let CopyHeaders { full_group_state, group_state, owner_key_confirmation, display_names, .. } =
        CopyHeaders::of(&copy);
    let members = HOST_LINE.get().checked_add(1).unwrap();
    let limits = Limits { max_hosted_members: u32::from(members), ..managing_limits() };
    let refusal = |copy: &[u8], status: Status| refusal_of(copy, keys.next(0), limits, status);
    // The bytes after its display names are longer than all the device has room for.
    let past = super::host::longest_full_group_state_taken(first_suite(), members);
    let state_length = full_group_state.checked_add(LENGTH_PLACE).unwrap();
    let long = with_more(with_longer_message(&copy, display_names, past), state_length, past);
    assert_eq!(refusal(&long, Status::Discarded), Rule::Malformed);
    // They are a tail longer than any may be if the display names are of a later minor version.
    refusal(&with_later_minor_version(long.clone(), display_names), Status::Capacity);
    // Each header in it breaks the rule that it breaks in a state the device has room for.
    let headers = [
        (group_state, MessageKind::GroupState),
        (owner_key_confirmation, MessageKind::OwnerKeyConfirmation),
        (display_names, MessageKind::DisplayNames),
    ];
    let breaks = [
        (0, NO_MAJOR_VERSION, Rule::MajorVersion),
        (KIND_PLACE, UNKNOWN_KIND, Rule::UnknownKind),
        (KIND_PLACE, MessageKind::HostLine.value(), Rule::Malformed),
        (LENGTH_PLACE, u8::MAX, Rule::Length),
    ];
    for (header, kind) in headers {
        for (place, value, rule) in breaks {
            for copy in [&copy, &long] {
                let mut changed = copy.clone();
                changed[header.checked_add(place).unwrap()] = value;
                assert_eq!(refusal(&changed, Status::Discarded), rule, "{kind:?} {place} {value}");
            }
        }
    }
    // Its list of lines says that it is longer than what is left.
    let lines = after_message(&copy, group_state);
    for copy in [&copy, &long] {
        let mut changed = copy.clone();
        changed[lines] = u8::MAX;
        assert_eq!(refusal(&changed, Status::Discarded), Rule::Malformed);
    }
}

#[test]
fn a_copy_moves_a_group_member_only_by_updates_from_its_epoch_on() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    update(host, &keys, 0);
    storage.store_all(host);
    let one = copy_of(storage);
    update(host, &keys, 1);
    storage.store_all(host);
    approve_state(host, storage, &keys);
    let two = copy_of(storage);
    // The member has heard of none of the updates.
    let member = &mut nodes[FIRST];
    let later = without_first_update(&two);
    assert_eq!(give_copy(&mut member.core, &later, keys.next(2), later.len()), Err(Status::Discarded));
    assert_eq!(refused_by(&member.core), Rule::Epoch);
    give_copy(&mut member.core, &one, keys.next(1), one.len()).unwrap();
    storages[FIRST].store_all(member);
    assert_eq!((member.core.state().role, member.core.state().epoch), (Role::Member, NEXT_EPOCH));
    // Of the copy before nothing is kept, also of an epoch that the next one has no update of.
    let member = &mut nodes[SECOND];
    give_copy(&mut member.core, &two, keys.next(2), two.len()).unwrap();
    storages[SECOND].store_all(member);
    assert_eq!(member.core.state().epoch, THIRD_EPOCH);
    let updates = |storage: &Storage| {
        let kept = storage.kept().into_iter().filter(|(kind, _)| *kind == RecordKind::OwnerKeyUpdate);
        kept.map(|(_, epoch)| epoch).collect::<Vec<_>>()
    };
    assert_eq!(updates(&storages[SECOND]), [TEST_EPOCH, NEXT_EPOCH].map(u32::from));
    give_copy(&mut member.core, &later, keys.next(2), later.len()).unwrap();
    storages[SECOND].store_all(member);
    assert_eq!(updates(&storages[SECOND]), [u32::from(NEXT_EPOCH)]);
    // Nor what the updates before were not kept from: one with an earlier update comes back whole.
    give_copy(&mut member.core, &two, keys.next(2), two.len()).unwrap();
    storages[SECOND].store_all(member);
    let mut restarted = storages[SECOND].start(&mut memory, config);
    storages[SECOND].store_all(&mut restarted);
    assert_eq!(updates(&storages[SECOND]), [TEST_EPOCH, NEXT_EPOCH].map(u32::from));
}

#[test]
fn a_device_that_made_its_update_after_a_copy_leaves_the_room_that_a_host_leaves() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let kept = usize::try_from(KEPT_UPDATES).unwrap();
    let of_a_host = kept.checked_sub(1).unwrap();
    // Also after a loss of power: the records say that the device has made its own.
    for restarts in [false, true] {
        let mut memories = memories(&config, DEVICES);
        let (_, storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
        let copy = copy_of(&storages[HOST]);
        let mut memory = Memory::new(&config, 0);
        let mut restarted = Memory::new(&config, 0);
        let (mut new_host, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
        give_copy(&mut new_host.core, &copy, keys.next(0), copy.len()).unwrap();
        storage.store_all(&mut new_host);
        for after in 0..of_a_host {
            update(&mut new_host, &keys, after);
            storage.store_all(&mut new_host);
        }
        if restarts {
            new_host = storage.start(&mut restarted, config);
            storage.store_all(&mut new_host);
        }
        let one_more = new_host.core.update_owner_key(START, keys.next(of_a_host), keys.next(kept));
        assert_eq!(one_more, Err(Status::Capacity), "restarts: {restarts}");
        assert!(poll_record(&mut new_host.core).is_none());
        assert_eq!(new_host.core.state().epoch, epoch_after(of_a_host));
    }
}

/// The limits of a device that keeps the fewest owner key updates of a host.
fn limits_keeping_fewest() -> Limits {
    Limits { kept_owner_key_updates: MIN_KEPT_OWNER_KEY_UPDATES, ..managing_limits() }
}

#[test]
fn a_device_that_keeps_the_fewest_updates_of_a_host_takes_a_copy_with_as_many_after_its_group_state() {
    let keys = OwnerKeys::new();
    let fewest = usize::try_from(MIN_KEPT_OWNER_KEY_UPDATES).unwrap();
    let mut memories = memories(&managing_config(), DEVICES);
    let (_, storages, _) = devices_with_copy(&mut memories, managing_config(), &keys, [0, fewest]);
    let copy = copy_of(&storages[HOST]);
    let config = config_with(limits_keeping_fewest(), KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut node.core, &copy, keys.next(fewest), copy.len()).unwrap();
    storage.store_all(&mut node);
    assert_eq!((node.core.state().role, node.core.state().epoch), (Role::HostWithoutGroupState, epoch_after(fewest)));
}

/// Another new device of a test.
const OTHER_NEW_DEVICE: usize = 4;

#[test]
fn a_host_leaves_room_in_its_copy_for_the_update_that_a_device_with_the_copy_makes() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let kept = usize::try_from(KEPT_UPDATES).unwrap();
    let of_the_host = kept.checked_sub(1).unwrap();
    let one_more = |core: &mut Core<'_>, after: usize| {
        let refused = core.update_owner_key(START, keys.next(after), keys.next(after.checked_add(1).unwrap()));
        assert!(poll_record(core).is_none());
        refused
    };
    // The host makes one update fewer in a row than a device keeps, and nothing of one more.
    let host = &mut nodes[HOST];
    for after in 0..of_the_host {
        update(host, &keys, after);
        storages[HOST].store_all(host);
    }
    assert_eq!(one_more(&mut host.core, of_the_host), Err(Status::Capacity));
    assert_eq!(host.core.state().epoch, TEST_EPOCH.checked_add(u16::try_from(of_the_host).unwrap()).unwrap());
    // A device that takes its copy makes the next one, as many after the group state as a device keeps, and
    // no further one before a group state is approved on it.
    let copy = copy_of(&storages[HOST]);
    let mut memory = Memory::new(&config, 0);
    let (mut new_host, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new_host.core, &copy, keys.next(of_the_host), copy.len()).unwrap();
    storage.store_all(&mut new_host);
    update(&mut new_host, &keys, of_the_host);
    storage.store_all(&mut new_host);
    assert_eq!(one_more(&mut new_host.core, kept), Err(Status::Capacity));
    // Its copy is taken by a device of the same limits, which makes no update after so many, and not by
    // one that keeps fewer: nothing would lead it on from the group state.
    let copy = copy_of(&storage);
    let fewer = config_with(limits_keeping_fewest(), KeyLocation::InLibrary);
    let mut fewer_memory = Memory::new(&fewer, 0);
    let (mut keeping_fewer, _) = new_device(&mut fewer_memory, fewer, OTHER_NEW_DEVICE);
    assert_eq!(give_copy(&mut keeping_fewer.core, &copy, keys.next(kept), copy.len()), Err(Status::Capacity));
    assert!(poll_record(&mut keeping_fewer.core).is_none());
    let mut other_memory = Memory::new(&config, 0);
    let (mut other, mut other_storage) = new_device(&mut other_memory, config, OTHER_NEW_DEVICE);
    give_copy(&mut other.core, &copy, keys.next(kept), copy.len()).unwrap();
    other_storage.store_all(&mut other);
    assert_eq!(other.core.state().role, Role::HostWithoutGroupState);
    assert_eq!(one_more(&mut other.core, kept), Err(Status::Capacity));
    // With the group state of the epoch reached approved the count begins again, on either device.
    new_host.core.draft_begin().unwrap();
    new_host.core.draft_add_member(None, NEW_NAME).unwrap();
    approve_drafted(&mut new_host, &mut storage, &keys);
    update(&mut new_host, &keys, kept);
    let host = &mut nodes[HOST];
    approve_state(host, &mut storages[HOST], &keys);
    update(host, &keys, of_the_host);
}

#[test]
fn a_long_message_discarded_while_a_copy_is_taken_leaves_no_group_it_reached() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    // A copy of a later group state of the epoch of the member, and one of the epoch after it.
    approve_state(host, storage, &keys);
    let same_epoch = copy_of(storage);
    update(host, &keys, 0);
    storage.store_all(host);
    let one = copy_of(storage);
    let link = &one[PREFIX_LENGTH..after_message(&one, PREFIX_LENGTH)];
    let member = &mut nodes[FIRST];
    let length = member.core.areas.message_in.len().checked_add(1).unwrap();
    let content = length.checked_sub(MESSAGE_HEADER_LENGTH).unwrap();
    let list = u32::try_from(content.checked_sub(LIST_LENGTH).unwrap()).unwrap().to_be_bytes();
    let header = [OWN_MAJOR_VERSION, OWN_MINOR_VERSION, MessageKind::HostLine.value(), 0, 0, 0, 0];
    let start = [&with_length(header.to_vec(), content)[..], &list, link].concat();
    let rest = vec![0; length.checked_sub(start.len()).unwrap()];
    let length = u64::try_from(length).unwrap();
    member.core.receive(MESSAGE_TIME, &anyone(), length, 0, &start).unwrap();
    assert!(member.core.group_records.next_group.is_some(), "the link leads to the Group of the next epoch");
    give_copy(&mut member.core, &same_epoch, keys.next(0), same_epoch.len()).unwrap();
    assert!(member.core.changes_group());
    // The rest is no owner key update.
    let offset = u64::try_from(start.len()).unwrap();
    assert_eq!(member.core.receive(MESSAGE_TIME, &anyone(), length, offset, &rest), Err(Status::Discarded));
    assert!(member.core.group_records.next_group.is_none());
    storages[FIRST].store_all(member);
    // The host's own message with that update is taken afterwards.
    settle_stored(&mut nodes, &mut storages);
    assert_eq!(nodes[FIRST].core.state().epoch, NEXT_EPOCH);
}

#[test]
fn a_copy_taken_between_the_parts_of_a_long_message_keeps_its_group() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    update(host, &keys, 0);
    storage.store_all(host);
    let one = copy_of(storage);
    update(host, &keys, 1);
    storage.store_all(host);
    let two = copy_of(storage);
    // A `HostLine` longer than the area for messages, whose owner key updates begin with the second.
    let first_end = after_message(&two, PREFIX_LENGTH);
    let second = &two[first_end..after_message(&two, first_end)];
    let member = &mut nodes[FIRST];
    let length = member.core.areas.message_in.len().checked_add(1).unwrap();
    let content = length.checked_sub(MESSAGE_HEADER_LENGTH).unwrap();
    let list = u32::try_from(content.checked_sub(LIST_LENGTH).unwrap()).unwrap().to_be_bytes();
    let header = [OWN_MAJOR_VERSION, OWN_MINOR_VERSION, MessageKind::HostLine.value(), 0, 0, 0, 0];
    // The core begins to read it once it has a whole packet header of it.
    let (begun, rest) = second.split_at(PACKET_HEADER_LENGTH);
    let start = [&with_length(header.to_vec(), content)[..], &list, begun].concat();
    let length = u64::try_from(length).unwrap();
    member.core.receive(MESSAGE_TIME, &anyone(), length, 0, &start).unwrap();
    assert!(member.core.long_message.is_some());
    // The member takes a copy with the first, and has no room to report the epoch.
    fill_events(&mut member.core);
    give_copy(&mut member.core, &one, keys.next(1), one.len()).unwrap();
    store_alone(&mut member.core, &mut storages[FIRST]);
    assert_eq!(member.core.state().epoch, TEST_EPOCH);
    let group = |core: &Core<'_>| core.areas.next_group[..core.group_records.next_group.unwrap().get()].to_vec();
    let taken = group(&member.core);
    let offset = u64::try_from(start.len()).unwrap();
    member.core.receive(MESSAGE_TIME, &anyone(), length, offset, rest).unwrap();
    assert_eq!(group(&member.core), taken, "the Group of the copy stays until the member moves to it");
    storages[FIRST].store_all(member);
    while member.core.poll_event().unwrap().is_some() {}
    storages[FIRST].store_all(member);
    let held = member.core.managed_group().map(|group| group.epoch);
    assert_eq!((held.ok(), member.core.state().epoch), (Some(NEXT_EPOCH), NEXT_EPOCH));
}

/// The owner key updates made in a row on the device that becomes the host, each number of them that it
/// makes from one group state.
const UPDATES_ON_NEW_HOST: [usize; 2] = [1, 2];

/// The device that took the copy of a group whose host approved a group state after `copied` owner key
/// updates, with `made` more updates made on it and the first group state after them approved: a group
/// member if `is_member`, else a new device. With `restarts` it is started again from its records after
/// each update. The devices of the group with it as the last, their messages passed.
fn devices_with_new_host<'m>(
    memories: &'m mut [Memory],
    keys: &OwnerKeys,
    [copied, made]: [usize; 2],
    (is_member, restarts): (bool, bool),
) -> Vec<Node<'m>> {
    let config = managing_config();
    let (group, rest) = memories.split_at_mut(DEVICES);
    let (first, restarted) = rest.split_first_mut().unwrap();
    let (mut nodes, mut storages, _) = devices_with_copy(group, config, keys, [copied, 0]);
    let copy = copy_of(&storages[HOST]);
    let (mut new_host, mut storage) =
        if is_member { (nodes.remove(FIRST), storages.remove(FIRST)) } else { new_device(first, config, NEW_DEVICE) };
    give_copy(&mut new_host.core, &copy, keys.next(copied), copy.len()).unwrap();
    storage.store_all(&mut new_host);
    for (after, memory) in (copied..copied.checked_add(made).unwrap()).zip(restarted) {
        update(&mut new_host, keys, after);
        storage.store_all(&mut new_host);
        if restarts {
            new_host = storage.start(memory, config);
        }
    }
    new_host.core.draft_begin().unwrap();
    if !is_member {
        new_host.core.draft_add_member(None, NEW_NAME).unwrap();
    }
    // A device started again stores its random seed before the approval is taken.
    let owner = keys.owner_of(&new_host.core);
    approve_with_seed(&mut new_host, &mut storage, &owner);
    storage.store_all(&mut new_host);
    // The first group state of the epoch of the new host: its owner key is confirmed first.
    assert_eq!(keys.answer(&mut new_host.core), [CONFIRMATION_SIGNED, (MessageKind::GroupState, SIGNING_KEY_OWNER)]);
    nodes.push(new_host);
    storages.push(storage);
    settle_stored(&mut nodes, &mut storages);
    nodes
}

/// The epoch reached by `updates` owner key updates from the first one.
fn epoch_after(updates: usize) -> u16 {
    TEST_EPOCH.checked_add(u16::try_from(updates).unwrap()).unwrap()
}

#[test]
fn every_device_follows_a_host_that_made_several_owner_key_updates_after_its_copy() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    // The updates of the copy itself, the updates made on the device, whether it is a group member, and
    // whether it loses power after each update.
    for copied in [0, 1] {
        for made in UPDATES_ON_NEW_HOST {
            for kind in [(false, false), (true, false), (false, true), (true, true)] {
                let mut memories = memories(&config, DEVICES + 1 + made);
                let nodes = devices_with_new_host(&mut memories, &keys, [copied, made], kind);
                for (position, node) in nodes.iter().enumerate() {
                    let state = node.core.state();
                    let case = format!("{copied} copied, {made} made, {kind:?}, device {position}");
                    assert_eq!((state.epoch, state.ready), (epoch_after(copied + made), true), "{case}");
                    assert_eq!(state.group_state_number, Some(FIRST_GROUP_STATE_NUMBER), "{case}");
                }
            }
        }
    }
}

#[test]
fn a_host_whose_updates_were_made_again_on_another_device_follows_it_past_them() {
    /// The updates the host made of which nothing was heard.
    const LOST: usize = 2;
    /// The updates the devices keep: one more than those, for the update the new device makes past them.
    const KEPT: u32 = KEPT_UPDATES + 1;
    let keys = OwnerKeys::new();
    let config = config_with(Limits { kept_owner_key_updates: KEPT, ..managing_limits() }, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = devices_with_copy(&mut memories, config, &keys, [0, 0]);
    let copy = copy_of(&storages[HOST]);
    for after in 0..LOST {
        update(&mut nodes[HOST], &keys, after);
        storages[HOST].store_all(&mut nodes[HOST]);
    }
    // The group owner makes the same updates and one more on a new device, from the copy before them.
    let (mut new_host, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new_host.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new_host);
    for after in 0..=LOST {
        update(&mut new_host, &keys, after);
        storage.store_all(&mut new_host);
    }
    new_host.core.draft_begin().unwrap();
    new_host.core.draft_add_member(None, NEW_NAME).unwrap();
    approve_drafted(&mut new_host, &mut storage, &keys);
    nodes.push(new_host);
    storages.push(storage);
    settle_stored(&mut nodes, &mut storages);
    for (node, role) in [(FIRST, Role::Member), (SECOND, Role::Member), (HOST, Role::Member), (NEW_DEVICE, Role::Host)]
    {
        let state = nodes[node].core.state();
        assert_eq!((state.role, state.epoch), (role, epoch_after(LOST + 1)), "{node}");
        assert_eq!((state.group_state_number, state.ready), (Some(FIRST_GROUP_STATE_NUMBER), true), "{node}");
    }
}

/// What the group owner approved on a host that did not take it.
#[derive(Clone, Copy, Debug)]
enum Begun {
    /// The owner key update that the new host makes later.
    OwnerKeyUpdate,
    /// A group state.
    GroupState,
}

/// The devices of [`devices_with_copy`] after `copied` owner key updates, with the first group member as
/// the host of the next epoch: it took the copy, the next update was made on it, and a group state
/// approved, of which nothing has reached the others yet. Before that the group owner had approved `begun`
/// on the host, if anything, and the group copy with it was not saved.
fn devices_with_host_about_to_be_lost<'m>(
    memories: &'m mut [Memory],
    keys: &OwnerKeys,
    copied: usize,
    begun: Option<Begun>,
) -> (Vec<Node<'m>>, Vec<Storage>) {
    let config = managing_config();
    let (mut nodes, mut storages, _) = devices_with_copy(memories, config, keys, [copied, 0]);
    let copy = copy_of(&storages[HOST]);
    if let Some(approved) = begun {
        match approved {
            Begun::OwnerKeyUpdate => update(&mut nodes[HOST], keys, copied),
            Begun::GroupState => {
                nodes[HOST].core.draft_begin().unwrap();
                approve_signed(&mut nodes[HOST], keys);
            }
        }
        let approved = storages[HOST].store_next(&mut nodes[HOST].core).map(|(kind, ..)| kind);
        let failed = storages[HOST].fail_next(&mut nodes[HOST].core);
        assert_eq!((approved, failed), (Some(RecordKind::ApprovedChange), Some(RecordKind::GroupCopy)));
    }
    let (new_host, storage) = (&mut nodes[FIRST], &mut storages[FIRST]);
    give_copy(&mut new_host.core, &copy, keys.next(copied), copy.len()).unwrap();
    storage.store_all(new_host);
    update(new_host, keys, copied);
    storage.store_all(new_host);
    approve_state(new_host, storage, keys);
    (nodes, storages)
}

/// Passes the messages of `nodes` and writes their records until nothing is left. Of the records of the
/// last device, the one after `failed` others fails, and nothing more is passed once that device has no
/// other record to write; or, if `lost`, that device loses its power before that record is written. The kind
/// of that record, or `None` if the device has no more than `failed` records.
fn settle_with_failed_record_of_last(
    nodes: &mut [Node<'_>],
    storages: &mut [Storage],
    failed: usize,
    lost: bool,
) -> Option<RecordKind> {
    let (storage, others) = storages.split_last_mut().unwrap();
    let (mut written, mut rounds) = (0_usize, Rounds::default());
    loop {
        settle_stored(nodes, others);
        let before = written;
        let mut failed_kind = None;
        let device = nodes.last_mut().unwrap();
        while let Some(polled) = poll_record(&mut device.core) {
            rounds.begin();
            if written == failed && lost {
                return Some(polled.kind);
            }
            if written == failed {
                failed_kind = Some(polled.kind);
                device.core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
            } else {
                storage.confirm(&mut device.core, polled);
            }
            device.take_events();
            written = written.checked_add(1).unwrap();
        }
        if failed_kind.is_some() || written == before {
            return failed_kind;
        }
    }
}

/// Checks that the host of [`devices_with_host_about_to_be_lost`] after `copied` owner key updates starts as
/// a group member of the new host from the records it is left with: after any one of the records it writes
/// for that failed, or, if `lost`, after it lost its power before any one of them. `begun` is what the group
/// owner had approved on it that it did not take.
fn assert_former_host_starts(copied: usize, begun: Option<Begun>, lost: bool) {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let (mut failed, mut rounds) = (0_usize, Rounds::default());
    loop {
        rounds.begin();
        let mut memories = memories(&config, DEVICES);
        let mut memory = Memory::new(&config, 0);
        let (mut nodes, mut storages) = devices_with_host_about_to_be_lost(&mut memories, &keys, copied, begun);
        let Some(kind) = settle_with_failed_record_of_last(&mut nodes, &mut storages, failed, lost) else { break };
        let case = format!("{copied} updates, begun {begun:?}, record {failed} ({kind:?})");
        // The power is lost here.
        let started = storages[HOST].try_start(&mut memory, config);
        assert!(started.is_ok(), "{case}: {:?} with {:?}", started.err(), storages[HOST].kept());
        nodes[HOST] = started.unwrap();
        // It goes on as a group member of the new host, with none of the records of a host.
        settle_stored(&mut nodes, &mut storages);
        let state = nodes[HOST].core.state();
        let reached = epoch_after(copied.checked_add(1).unwrap());
        assert_eq!((state.role, state.epoch, state.ready), (Role::Member, reached, true), "{case}");
        let left: Vec<_> = storages[HOST].kept().into_iter().filter(|(kind, _)| OF_A_HOST.contains(kind)).collect();
        assert_eq!(left, [], "{case}");
        failed = failed.checked_add(1).unwrap();
    }
    assert!(failed > OF_A_HOST.len(), "{failed} records");
}

// The owner key updates before the copy, and whether the update the new host makes was begun on the host
// too: a test for each, so that they run side by side.

#[test]
fn a_former_host_starts_from_the_records_it_left_whichever_one_of_them_failed() {
    assert_former_host_starts(0, None, false);
}

#[test]
fn a_former_host_that_had_begun_the_update_starts_whichever_record_failed() {
    assert_former_host_starts(0, Some(Begun::OwnerKeyUpdate), false);
}

#[test]
fn a_former_host_starts_after_a_copy_with_an_update_whichever_record_failed() {
    assert_former_host_starts(1, None, false);
}

#[test]
fn a_former_host_that_had_begun_the_update_after_one_before_starts_whichever_record_failed() {
    assert_former_host_starts(1, Some(Begun::OwnerKeyUpdate), false);
}

#[test]
fn a_former_host_with_a_group_state_not_taken_starts_whichever_record_failed() {
    assert_former_host_starts(1, Some(Begun::GroupState), false);
}

#[test]
fn a_former_host_with_a_group_state_not_taken_starts_wherever_it_lost_its_power() {
    assert_former_host_starts(0, Some(Begun::GroupState), true);
}
