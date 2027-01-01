// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A bootstrapped device until a group state names it, and the restarts of both sides (goal 2; format 8.5,
//! 9.7, 9.9; C.1 and C.3, rows of the bootstrapped device and of the host).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::events::{EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_HOST_LOST, EVENT_KIND_READY};
use super::names::{RecordKind, Role, Rule, StopReason};
use super::removal::ClearReply;
use super::transmit::Destination;
use super::unit_bootstrap_support::*;
use super::unit_copied::reference_record;
use super::unit_group_support::{TestGroup, key_pair_from};
use super::unit_packets_support::{device_private, sealed_by};
use super::unit_pipes_support::{Node, Passed, memories, session_in, signed_with};
use super::unit_removal::absence_host_line;
use super::unit_session_support::{START, external_core, poll_message};
use super::unit_state::{AskedAgain, decoded, fail_record, host_line_message, numbered, update_with};
use super::unit_support::{Memory, Polled, built_suites, first_suite, poll_record};
use crate::codec::{
    Announcement, AnyMessage, CipherSuite, Element, KeyNotInGroup, LineIndex, MessageKind, Number, OWN_MINOR_VERSION,
    SessionAnnouncement, SliceWriter,
};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The group state of the host when it bootstraps the device.
const SHOWN: Number = Number::of(2);
/// The group state that names the device.
const NAMING: Number = Number::of(3);
/// The line of the device in it.
const NEW_LINE: LineIndex = LineIndex::of(1);
/// The generation of the records of the group state a new device is shown.
const SHOWN_GENERATION: u32 = 1;
/// The records of a group state shown, in the order in which they are written.
const SHOWN_KINDS: [RecordKind; 4] =
    [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group];

/// Gives `bytes` to the new device as from anyone; the check, if it was discarded.
fn give_new(nodes: &mut [Node<'_>], bytes: &[u8]) -> Result<(), Rule> {
    deliver(nodes, NEW, HOST, bytes)
}

#[test]
fn a_bootstrapped_device_goes_on_after_a_restart() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let state = nodes[NEW].core.state();
    assert_eq!((state.role, state.group_state_number, state.ready), (Role::NewDevice, Some(SHOWN), false));
    let hosted = nodes[HOST].core.state().application_data_hash;
    assert_eq!((state.application_data_hash, hosted.as_bytes().is_empty()), (hosted, false));
    // It is no new device any more, for a code and for the host.
    assert_eq!(nodes[NEW].core.device_code_length().map(|length| length > 0), Some(true));
    assert_eq!(nodes[NEW].core.start_bootstrapping(START, &[], PROPOSED_NAME), Err(Status::WrongState));
    let (kinds, discarded) = settle_on(&mut nodes, &mut disks);
    assert_eq!(discarded, []);
    // It announces its session alone, and the host answers it as it does a group member and gives it its
    // line and its name.
    assert_eq!(
        kinds,
        [
            (NEW, MessageKind::SessionAnnouncement),
            (HOST, MessageKind::AddressedSessionAnnouncement),
            (NEW, MessageKind::AddressedSessionAnnouncement),
            (HOST, MessageKind::Packet),
            (HOST, MessageKind::Packet),
        ]
    );
    let host = nodes[HOST].device();
    let slot = nodes[NEW].core.peer_slot(host.as_bytes()).unwrap();
    assert!(nodes[NEW].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some());
}

#[test]
fn the_records_of_the_group_state_that_names_a_bootstrapped_device_are_asked_for_again() {
    for failing in [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState] {
        for again in AskedAgain::ALL {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
            bootstrap_on(&mut nodes, &mut disks);
            let message = host_line_message(&naming_new_device(&nodes, NAMING), NEW_LINE);
            give_new(&mut nodes, &message).unwrap();
            let failed = fail_record(&mut nodes[NEW].core, failing);
            let state = nodes[NEW].core.state();
            assert_eq!((state.role, state.group_state_number), (Role::NewDevice, Some(SHOWN)));
            again.call(&mut nodes[NEW].core);
            let written = store_all(&mut nodes[NEW]);
            let same = |polled: &&Polled| polled.kind == failing && polled.bytes == failed.last().unwrap().bytes;
            assert_eq!(written.iter().filter(same).count(), 1, "{failing:?} {again:?}");
            let state = nodes[NEW].core.state();
            assert_eq!((state.role, state.group_state_number), (Role::Member, Some(NAMING)), "{failing:?} {again:?}");
        }
    }
}

#[test]
fn a_bootstrapping_whose_records_are_not_all_written_begins_again() {
    for written in 0..SHOWN_KINDS.len() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        store_on(&mut nodes[NEW], &mut disks[NEW]);
        let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        assert_eq!(give_new(&mut nodes, &packet.bytes), Ok(()));
        let records = store_all(&mut nodes[NEW]);
        assert_eq!(records.iter().map(|record| record.kind).collect::<Vec<_>>(), SHOWN_KINDS);
        records.into_iter().take(written).for_each(|record| disks[NEW].apply(record));
        nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
        start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
        nodes[NEW].core.start_bootstrapping(START, &code, PROPOSED_NAME).unwrap();
        assert_eq!(nodes[NEW].core.state().role, Role::Outside);
        assert_eq!(settle_on(&mut nodes, &mut disks).1, [], "after {written} records");
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
        assert!(nodes[HOST].core.admission_request(0).is_ok());
    }
}

#[test]
fn a_changed_record_of_a_bootstrapped_device_is_refused() {
    let changes = [RecordKind::GroupState, RecordKind::HostLine, RecordKind::Group];
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    for kind in changes {
        let mut again = Memory::new(&bootstrap_config(), 0);
        let mut disk = disks[NEW].clone();
        *disk.bytes_mut(kind).last_mut().unwrap() ^= 1;
        let refused = disk.try_restart(&mut again, &nodes[NEW]).and_then(|mut node| {
            let refused = start_on(&mut node, &mut disk);
            assert_eq!(start_on(&mut node, &mut disk), Err(Status::WrongState), "the core goes no further");
            refused
        });
        assert_eq!(refused.err(), Some(Status::InvalidRecord), "{kind:?}");
    }
}

/// The records of a device that was shown `group` with its line `line`, that line of the generation
/// `generation`.
fn shown_records(group: &TestGroup, line: LineIndex, generation: u32) -> Vec<(RecordKind, Vec<u8>)> {
    vec![
        (RecordKind::Group, group.group_record()),
        (RecordKind::GroupState, group.group_state_record_of(SHOWN_GENERATION, false)),
        (RecordKind::HostLine, group.host_line_record_of(line, generation)),
    ]
}

/// The group in which `host` is the host of a second member of the suite `suite`, in the group state shown.
fn group_of_two(suite: CipherSuite, host: Option<&[u8]>) -> TestGroup {
    let crypto = suite_crypto(suite).unwrap();
    let keys =
        [FIRST_KEY_BYTES[HOST], FIRST_KEY_BYTES[NEW]].map(|first| key_pair_from(crypto, Signer::Device, first).1);
    let [first, second] = keys;
    let host = host.map_or(first, <[u8]>::to_vec);
    numbered(TestGroup::new(suite, &[host, second], HOST_LINE).naming_recovery_key(), SHOWN)
}

#[test]
fn the_records_of_a_bootstrapped_device_are_checked_together() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, alone) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let group = group_of_two(first_suite(), Some(&nodes[HOST].public));
    let mut cases = vec![
        (shown_records(&group, HOST_LINE, SHOWN_GENERATION), None),
        (shown_records(&group, NEW_LINE, SHOWN_GENERATION), Some(Rule::Host)),
        // The line of the host in another group state.
        (
            [
                shown_records(&group, HOST_LINE, SHOWN_GENERATION),
                vec![(RecordKind::HostLine, alone.host_line_record_of(HOST_LINE, SHOWN_GENERATION))],
            ]
            .concat(),
            Some(Rule::InclusionProof),
        ),
    ];
    // A device key of one suite and the group of another.
    let others = built_suites().into_iter().filter(|suite| *suite != first_suite());
    cases.extend(others.map(|suite| {
        let other = group_of_two(suite, None);
        (shown_records(&other, HOST_LINE, SHOWN_GENERATION), Some(Rule::CipherSuite))
    }));
    for (records, refused) in cases {
        let mut again = Memory::new(&bootstrap_config(), 0);
        let mut disk = disks[NEW].clone();
        for (kind, bytes) in records {
            *disk.bytes_mut(kind) = bytes;
        }
        let mut node = disk.restart(&mut again, &nodes[NEW]);
        let started = node.core.start_session(START);
        match refused {
            None => {
                assert_eq!(started, Ok(()));
                assert_eq!(node.core.state().role, Role::NewDevice);
            }
            Some(rule) => {
                assert_eq!(started, Err(Status::InvalidRecord));
                assert_eq!(node.core.last_error().unwrap().rule, rule);
            }
        }
    }
}

#[test]
fn records_of_different_bootstrappings_are_no_group() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    bootstrap_on(&mut nodes, &mut disks);
    let group = group_of_two(first_suite(), Some(&nodes[HOST].public));
    let next = group.in_next_epoch(SHOWN);
    let earlier_group =
        [shown_records(&next, HOST_LINE, SHOWN_GENERATION), vec![(RecordKind::Group, group.group_record())]];
    for records in [shown_records(&group, HOST_LINE, SHOWN_GENERATION + 1), earlier_group.concat()] {
        let mut again = Memory::new(&bootstrap_config(), 0);
        let mut disk = disks[NEW].clone();
        for (kind, bytes) in records {
            *disk.bytes_mut(kind) = bytes;
        }
        let mut node = disk.restart(&mut again, &nodes[NEW]);
        start_on(&mut node, &mut disk).unwrap();
        node.core.start_bootstrapping(START, &code, PROPOSED_NAME).unwrap();
        let new = &node.core;
        assert_eq!(new.state().role, Role::Outside);
        // Nothing of those records stays.
        assert_eq!(new.held_index, super::records::ONLY_INDEX);
        let lengths = [new.group_records.group, new.group_records.group_state, new.group_records.host_line];
        assert_eq!(lengths, [None; 3]);
        let areas = [&*new.areas.group, &*new.areas.group_state, &*new.areas.host_line];
        assert!(areas.iter().all(|area| area.iter().all(|byte| *byte == 0)));
    }
}

/// How the group state that names the device comes to it.
#[derive(Clone, Copy, Debug)]
enum Naming {
    /// In a `HostLine`.
    HostLine,
    /// In a group state update of the host.
    Update,
}

/// The message in which the device gets `group` in this way.
fn naming_message(nodes: &mut [Node<'_>], group: &TestGroup, naming: Naming) -> Vec<u8> {
    match naming {
        Naming::HostLine => host_line_message(group, NEW_LINE),
        Naming::Update => {
            let private = device_private(&nodes[HOST].core);
            let content = update_with(&private, group, NEW, |parts| parts.number = SHOWN.get());
            let new = nodes[NEW].device();
            sealed_by(&mut nodes[HOST].core, &new, &decoded(&content))
        }
    }
}

#[test]
fn a_group_state_that_names_the_device_makes_it_a_group_member() {
    for naming in [Naming::HostLine, Naming::Update] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        bootstrap_on(&mut nodes, &mut disks);
        nodes[NEW].event_kinds();
        let group = naming_new_device(&nodes, NAMING);
        let message = naming_message(&mut nodes, &group, naming);
        assert_eq!(give_new(&mut nodes, &message), Ok(()), "{naming:?}");
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "not before its records are written");
        store_on(&mut nodes[NEW], &mut disks[NEW]);
        let state = nodes[NEW].core.state();
        assert_eq!((state.role, state.group_state_number), (Role::Member, Some(NAMING)));
        assert!(nodes[NEW].event_kinds().contains(&EVENT_KIND_GROUP_STATE_ACCEPTED));
        store_on(&mut nodes[NEW], &mut disks[NEW]);
        assert!(!disks[NEW].holds(RecordKind::ShownGroupState), "{naming:?}");
        // The same after a restart.
        nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
        start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
        assert_eq!(nodes[NEW].core.state().role, Role::Member);
    }
}

/// The host of this library shows no device a group state that names it: the records of the device are those
/// another host leaves.
#[test]
fn an_update_with_the_group_state_shown_that_names_the_device_is_accepted_as_a_later_one_is() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let mut after = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let group = naming_new_device(&nodes, SHOWN);
    for (kind, bytes) in shown_records(&group, HOST_LINE, SHOWN_GENERATION) {
        *disks[NEW].bytes_mut(kind) = bytes;
    }
    nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    // The host here holds the group state without the device: its line does not lead to the other root.
    assert_eq!(settle_on(&mut nodes, &mut disks).1, [(NEW, Rule::InclusionProof)]);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    nodes[NEW].event_kinds();
    let message = naming_message(&mut nodes, &group, Naming::Update);
    assert_eq!(give_new(&mut nodes, &message), Ok(()));
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "not before its records are written");
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let state = nodes[NEW].core.state();
    assert_eq!((state.role, state.group_state_number), (Role::Member, Some(SHOWN)));
    assert_eq!(nodes[NEW].event_kinds(), [EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_READY]);
    // The same packet again brings nothing new.
    let message = naming_message(&mut nodes, &group, Naming::Update);
    assert_eq!(give_new(&mut nodes, &message), Ok(()));
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    assert!(nodes[NEW].event_kinds().is_empty());
    assert!(!disks[NEW].holds(RecordKind::ShownGroupState));
    nodes[NEW] = disks[NEW].restart(&mut after, &nodes[NEW]);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    assert_eq!(nodes[NEW].core.state().role, Role::Member, "after a restart");
}

/// A host and the new device it bootstrapped, whose device key is outside the library, with the private
/// key.
fn bootstrapped_with_external_key<'m>(
    memories: &'m mut [Memory],
    external_memory: &'m mut Memory,
) -> (Vec<Node<'m>>, Vec<u8>) {
    let (mut nodes, _) = host_and_new(memories);
    let crypto = suite_crypto(first_suite()).unwrap();
    let (private, public) = key_pair_from(crypto, Signer::Device, FIRST_KEY_BYTES[NEW]);
    nodes[NEW].core = external_core(external_memory, external_bootstrap_config(), &public);
    nodes[NEW].public = public;
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let mut signed = Vec::new();
    for _ in 0..MOST_ROUNDS {
        for node in &mut nodes {
            store_all(node);
        }
        signed.extend(sign_requests(&mut nodes[NEW], &private));
        let messages = sent(&mut nodes);
        assert_eq!(deliver_all(&mut nodes, &messages), []);
    }
    // Nothing carries the announcement before a group state names the device: it is not asked for.
    assert!(!signed.contains(&MessageKind::SessionAnnouncement));
    assert!(nodes[NEW].core.is_bootstrapped());
    (nodes, private)
}

/// Gives the new device of `nodes` a group state `number` that names it.
fn name_new_device_in(nodes: &mut [Node<'_>], number: Number) {
    nodes[NEW].event_kinds();
    let members = [nodes[HOST].public.clone(), nodes[NEW].public.clone()];
    let group = numbered(TestGroup::new(first_suite(), &members, HOST_LINE), number);
    let message = host_line_message(&group, NEW_LINE);
    assert_eq!(give_new(nodes, &message), Ok(()));
    store_all(&mut nodes[NEW]);
    assert_eq!(nodes[NEW].core.state().group_state_number, Some(number));
}

#[test]
fn a_device_key_outside_the_library_signs_the_announcement_to_the_group_once_the_device_is_named() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut external_memory = Memory::new(&external_bootstrap_config(), 0);
    let (mut nodes, private) = bootstrapped_with_external_key(&mut memories, &mut external_memory);
    let sent_to_all =
        |nodes: &mut [Node<'_>]| sent(nodes).into_iter().find(|message| message.destination == Destination::AllDevices);
    // A cancelled signature drops the announcement that waited for it.
    let named = nodes[NEW].core.state().group_state_number.map(|number| number.plus(1));
    name_new_device_in(&mut nodes, named.unwrap());
    let request = nodes[NEW].core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
    let request_id = request.request_id;
    assert!(sent_to_all(&mut nodes).is_none(), "not signed yet");
    nodes[NEW].core.cancel_signature_request(request_id).unwrap();
    assert_eq!(nodes[NEW].core.cancel_signature_request(request_id), Err(Status::InvalidArgument), "once");
    assert!(nodes[NEW].core.poll_signature_request().unwrap().is_none());
    assert!(sent_to_all(&mut nodes).is_none());

    // The next announcement of the session asks again.
    name_new_device_in(&mut nodes, named.unwrap().plus(1));
    let request = nodes[NEW].core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
    let (request_id, content) = (request.request_id, request.signed_content.to_vec());
    let mut signature = vec![0; first_suite().lengths().device_signature];
    let supplied = |core: &mut Core<'_>, signature: &[u8]| core.supply_signature(request_id, signature);
    assert_eq!(supplied(&mut nodes[NEW].core, &signature), Err(Status::InvalidArgument));
    assert_eq!(nodes[NEW].core.last_error().unwrap().rule, Rule::Signature);
    sign_with(&private, &content, &mut signature);
    assert_eq!(supplied(&mut nodes[NEW].core, &signature), Ok(()));
    let announced = sent_to_all(&mut nodes).unwrap();
    assert_eq!(session_in(&announced.bytes).device_signature, signature);
    assert!(nodes[NEW].core.poll_signature_request().unwrap().is_none(), "signed once");
}

#[test]
fn a_key_not_in_group_asks_for_the_signature_of_the_announcement_its_answer_carries() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut external_memory = Memory::new(&external_bootstrap_config(), 0);
    let (mut nodes, _) = bootstrapped_with_external_key(&mut memories, &mut external_memory);
    let named = nodes[NEW].core.state().group_state_number.map(|number| number.plus(1));
    name_new_device_in(&mut nodes, named.unwrap());
    // The announcement to the group is dropped with its signature: nothing waits for one any more.
    let request_id = nodes[NEW].core.poll_signature_request().unwrap().unwrap().request_id;
    nodes[NEW].core.cancel_signature_request(request_id).unwrap();
    sent(&mut nodes);
    assert!(nodes[NEW].core.poll_signature_request().unwrap().is_none());

    let device = nodes[NEW].device();
    let session = nodes[NEW].core.session.unwrap().reference;
    let notice = KeyNotInGroup {
        minor_version: OWN_MINOR_VERSION,
        device: device.as_bytes(),
        session: session.as_bytes(),
        tail: &[],
    };
    let mut bytes = vec![0; super::messages::longest_message_taken(first_suite())];
    let mut writer = SliceWriter::new(&mut bytes);
    notice.write(first_suite(), &mut writer).unwrap();
    let length = writer.written();
    let answers = |nodes: &mut [Node<'_>]| {
        let answer = |message: &Passed| message.from == NEW && matches!(message.destination, Destination::Reply { .. });
        sent(nodes).iter().filter(|message| answer(message)).count()
    };
    assert_eq!(give_new(&mut nodes, &bytes[..length]), Ok(()));
    // The answer carries the announcement to the group, so it waits for the signature.
    let request = nodes[NEW].core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
    let request_id = request.request_id;
    assert_eq!(answers(&mut nodes), 0, "not signed yet");
    // A cancelled signature drops the answer: it is neither sent nor asked for again.
    nodes[NEW].core.cancel_signature_request(request_id).unwrap();
    assert!(nodes[NEW].core.poll_signature_request().unwrap().is_none());
    assert_eq!(answers(&mut nodes), 0);
}

#[test]
fn a_restart_while_the_records_of_a_member_are_written_loses_nothing() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let group = naming_new_device(&nodes, NAMING);
    let message = host_line_message(&group, NEW_LINE);
    assert_eq!(give_new(&mut nodes, &message), Ok(()));
    let mut records = store_all(&mut nodes[NEW]);
    records.extend(store_all(&mut nodes[NEW]));
    let member_kinds = [RecordKind::GroupState, RecordKind::OwnLine, RecordKind::HostLine];
    let whole = member_kinds.len();
    assert!(records[..whole].iter().all(|record| member_kinds.contains(&record.kind)), "{records:?}");
    assert!(records[whole..].iter().any(|record| record.kind == RecordKind::ShownGroupState));
    for written in 0..=records.len() {
        let mut again = Memory::new(&bootstrap_config(), 0);
        let mut disk = disks[NEW].clone();
        records[..written].iter().for_each(|record| disk.apply(record.clone()));
        let mut node = disk.restart(&mut again, &nodes[NEW]);
        start_on(&mut node, &mut disk).unwrap();
        let expected = if written < whole { (Role::NewDevice, Some(SHOWN)) } else { (Role::Member, Some(NAMING)) };
        assert_eq!((node.core.state().role, node.core.state().group_state_number), expected, "{written} records");
        store_on(&mut node, &mut disk);
        assert_eq!(disk.holds(RecordKind::ShownGroupState), written < whole);
    }
}

#[test]
fn a_group_state_that_does_not_name_the_device_changes_nothing() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let later = numbered(group, NAMING);
    let message = absence_host_line(&later, &[HOST_LINE]);
    assert_eq!(give_new(&mut nodes, &message), Err(Rule::None));
    let state = nodes[NEW].core.state();
    assert_eq!((state.role, state.group_state_number), (Role::NewDevice, Some(SHOWN)));
    assert!(store_all(&mut nodes[NEW]).is_empty());
    assert!(!nodes[NEW].event_kinds().contains(&EVENT_KIND_HOST_LOST));
}

#[test]
fn a_bootstrapped_device_follows_the_owner_into_the_next_epoch() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let next = group.in_next_epoch(SHOWN);
    assert_eq!(give_new(&mut nodes, &group.owner_key_update(&next)), Ok(()));
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let expected = (Role::NewDevice, next.group().epoch);
    assert_eq!((nodes[NEW].core.state().role, nodes[NEW].core.state().epoch), expected);
    nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    assert_eq!((nodes[NEW].core.state().role, nodes[NEW].core.state().epoch), expected, "after a restart");
}

#[test]
fn the_group_closure_stops_a_bootstrapped_device_for_good() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    assert_eq!(give_new(&mut nodes, &group.group_closure()), Ok(()));
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    assert_eq!(nodes[NEW].core.state().stop_reason, StopReason::GroupClosed);
    nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
    assert_eq!(start_on(&mut nodes[NEW], &mut disks[NEW]), Err(Status::Stopped));
}

#[test]
fn a_later_session_of_the_own_key_stops_a_bootstrapped_device() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let state = nodes[NEW].core.state();
    let session_key = nodes[NEW].core.areas.session_public.to_vec();
    let device = nodes[NEW].device();
    let session = SessionAnnouncement {
        minor_version: OWN_MINOR_VERSION,
        epoch: group.group().epoch,
        device: device.as_bytes(),
        session_key: &session_key[..first_suite().lengths().session_key],
        boot_count: state.boot_count.unwrap().plus(1),
        tail: &[],
        device_signature: &[],
    };
    let copied = signed_with(&device_private(&nodes[NEW].core), &group, &session);
    assert_eq!(give_new(&mut nodes, &copied), Ok(()));
    settle_on(&mut nodes, &mut disks);
    assert_eq!(nodes[NEW].core.state().stop_reason, StopReason::OwnKeyCopied);
}

/// The request of `node` for the signature of its `SessionAnnouncement`: its number, and the content signed
/// with `private`.
fn announcement_request(node: &mut Node<'_>, private: &[u8]) -> (u32, Vec<u8>) {
    let request = node.core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
    let mut signature = vec![0; first_suite().lengths().device_signature];
    sign_with(private, request.signed_content, &mut signature);
    (request.request_id, signature)
}

/// How the request for the signature that completes the evidence about the own key ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    /// The application gives the signature.
    Signed,
    /// It cancels the request.
    Cancelled,
    /// The session ends before it answers.
    Unanswered,
}

#[test]
fn a_copy_of_the_session_announced_as_a_new_device_stops_a_bootstrapped_device() {
    for asked in [Asked::Signed, Asked::Cancelled, Asked::Unanswered] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut external_memory = Memory::new(&external_bootstrap_config(), 0);
        let (mut nodes, private) = bootstrapped_with_external_key(&mut memories, &mut external_memory);
        let group = TestGroup::new(first_suite(), &[nodes[HOST].public.clone()], HOST_LINE);
        let (boot_count, device) = (nodes[NEW].core.state().boot_count.unwrap(), nodes[NEW].device());
        let session_key = nodes[HOST].core.areas.session_public[..first_suite().lengths().session_key].to_vec();
        let copy = SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: group.epoch,
            device: device.as_bytes(),
            session_key: &session_key,
            boot_count,
            tail: &[],
            device_signature: &[],
        };
        let copy = signed_with(&private, &group, &copy);
        assert_eq!(give_new(&mut nodes, &copy), Ok(()));
        let new = &mut nodes[NEW];
        new.event_kinds();
        let (mut request_id, mut signature) = announcement_request(new, &private);
        if asked != Asked::Signed {
            if asked == Asked::Cancelled {
                new.core.cancel_signature_request(request_id).unwrap();
            }
            // It is not asked for again in this session, and the next one takes the same boot count.
            assert!(new.core.poll_signature_request().unwrap().is_none());
            new.core.start_session(START).unwrap();
            store_all(new);
            assert_eq!(new.core.state().boot_count, Some(boot_count), "{asked:?}");
            (request_id, signature) = announcement_request(new, &private);
        }
        new.core.supply_signature(request_id, &signature).unwrap();
        // The application asks for records first, and not again before its next call gives the core something
        // (`api.md` 3.2): the record waits for it already.
        let evidence = poll_record(&mut new.core).unwrap();
        assert_eq!(evidence.kind, RecordKind::CopiedKeyEvidence, "{asked:?}");
        new.core.confirm_store(evidence.store_id, Status::Ok.value(), 0).unwrap();
        poll_message(&mut new.core);
        new.event_kinds();
        assert_eq!(new.core.state().stop_reason, StopReason::OwnKeyCopied, "{asked:?}");
    }
}

#[test]
fn the_host_keeps_its_admission_requests_over_a_restart() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
    nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::WrongState), "no session yet");
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    let request = nodes[HOST].core.admission_request(0).unwrap();
    assert_eq!((request.device, request.code_number), (nodes[NEW].device(), &number[..]));
    assert_eq!((request.device_key, request.proposed_display_name), (&nodes[NEW].public[..], PROPOSED_NAME));
    let by_number = nodes[HOST].core.admission_request_of(&number).unwrap();
    assert_eq!(by_number, request);
    // The two find each other again.
    let (kinds, discarded) = settle_on(&mut nodes, &mut disks);
    assert_eq!(discarded, []);
    assert!(kinds.contains(&(NEW, MessageKind::AddressedSessionAnnouncement)), "{kinds:?}");
    // The group owner refuses the device.
    nodes[HOST].core.drop_admission_request(&number).unwrap();
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    assert!(!disks[HOST].holds(RecordKind::AdmissionRequest));
    assert_eq!(nodes[HOST].core.drop_admission_request(&number), Err(Status::InvalidArgument));
}

/// The place of the first copied key.
const FIRST_COPIED: u32 = 0;

#[test]
fn a_request_of_a_device_whose_key_is_kept_as_copied_is_deleted_at_a_start() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let mut disk = disks[HOST].clone();
    disk.records.push((RecordKind::CopiedKeyReference, FIRST_COPIED, reference_record(&nodes[NEW])));
    nodes[HOST] = disk.restart(&mut again, &nodes[HOST]);
    start_on(&mut nodes[HOST], &mut disk).unwrap();
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    store_on(&mut nodes[HOST], &mut disk);
    assert!(!disk.holds(RecordKind::AdmissionRequest));
}

#[test]
fn a_request_that_ended_while_the_host_was_off_is_deleted() {
    // The group state it hosts names the device, or the device is the host no longer.
    for hosts in [true, false] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        bootstrap_on(&mut nodes, &mut disks);
        let mut group = naming_new_device(&nodes, NAMING);
        let mut disk = disks[HOST].clone();
        if hosts {
            disk.put(group.host_records(), &bootstrap_config());
        } else {
            group = numbered(
                TestGroup::new(
                    first_suite(),
                    &group.lines.iter().map(|line| line.member_key.clone()).collect::<Vec<_>>(),
                    NEW_LINE,
                ),
                NAMING,
            );
            disk.forget_host();
            disk.put(group.member_records(HOST_LINE), &bootstrap_config());
        }
        nodes[HOST] = disk.restart(&mut again, &nodes[HOST]);
        start_on(&mut nodes[HOST], &mut disk).unwrap();
        store_on(&mut nodes[HOST], &mut disk);
        assert!(!disk.holds(RecordKind::AdmissionRequest), "hosts: {hosts}");
        let expected = if hosts { Status::Empty } else { Status::NotHost };
        assert_eq!(nodes[HOST].core.admission_request(0), Err(expected));
    }
}

#[test]
fn a_changed_admission_request_is_refused() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    disks[HOST].bytes_mut(RecordKind::AdmissionRequest).push(0);
    let mut core = again.core(bootstrap_config());
    let bytes = disks[HOST].bytes_mut(RecordKind::AdmissionRequest).clone();
    let length = u64::try_from(bytes.len()).unwrap();
    let loaded = core.load_record(RecordKind::AdmissionRequest.value(), 0, length, 0, &bytes);
    assert_eq!(loaded, Err(Status::InvalidRecord));
}

#[test]
fn a_bootstrapped_device_discards_what_only_a_group_member_takes() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    // The announcement of the host beside its line, as a group member sends it.
    nodes[HOST].core.start_session(START).unwrap();
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    let announced = poll_message(&mut nodes[HOST].core).unwrap();
    let AnyMessage::SessionAnnouncement(session) = AnyMessage::decode(&announced.bytes, first_suite()).unwrap() else {
        panic!()
    };
    let line = group.proven_line(HOST_LINE);
    let mut reader = crate::codec::Reader::new(&line);
    let message = crate::codec::AnnouncementWithLine {
        minor_version: OWN_MINOR_VERSION,
        group_state_epoch: group.epoch,
        group_state_number: SHOWN,
        line: Element::read(&mut reader, first_suite()).unwrap(),
        announcement: Announcement::Session(session),
        tail: &[],
    };
    let mut bytes = super::unit_group_support::Bytes::default();
    Element::write(&message, first_suite(), &mut bytes).unwrap();
    assert_eq!(give_new(&mut nodes, &bytes.0), Err(Rule::None));
    // Alone it is taken: the host has a new session.
    assert_eq!(give_new(&mut nodes, &announced.bytes), Ok(()));
    assert_eq!(settle_on(&mut nodes, &mut disks).1, []);
}

#[test]
fn a_bootstrapped_device_and_its_host_send_a_kept_answer_again_for_the_same_announcement() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    bootstrap(&mut nodes, NEW);
    for (answers, announces) in [(HOST, NEW), (NEW, HOST)] {
        // A new session of the other device, whose own answer is lost.
        nodes[announces].core.start_session(START).unwrap();
        store_all(&mut nodes[announces]);
        let sent = sent(&mut nodes[announces..=announces]);
        let announcement = &sent.iter().find(|message| kind_of(&message.bytes) == MessageKind::SessionAnnouncement);
        let announcement = announcement.unwrap().bytes.clone();
        deliver(&mut nodes, answers, announces, &announcement).unwrap();
        let answer = addressed_by(&mut nodes, answers);
        assert_eq!(answer.len(), 1);
        for _ in 0..PAIR {
            deliver(&mut nodes, answers, announces, &announcement).unwrap();
            assert_eq!(addressed_by(&mut nodes, answers), answer);
        }
    }
}

/// The addressed session announcements node `node` sends now.
fn addressed_by(nodes: &mut [Node<'_>], node: usize) -> Vec<Vec<u8>> {
    let messages = sent(&mut nodes[node..=node]).into_iter().map(|message| message.bytes);
    messages.filter(|bytes| kind_of(bytes) == MessageKind::AddressedSessionAnnouncement).collect()
}

#[test]
fn a_host_sends_back_no_announcement_of_a_session_it_knows_from_the_bootstrapping_alone() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let acknowledgement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement.bytes), Ok(()));
    store_all(&mut nodes[HOST]);
    let (device, address) = (nodes[NEW].device(), nodes[NEW].address);
    let host = &mut nodes[HOST].core;
    let slot = host.peer_slot(device.as_bytes()).unwrap();
    assert_eq!(host.peer_table[slot].peer.as_ref().unwrap().announcement_length, 0);
    // It waited for the session before, which is forgotten since.
    host.clear_reply = Some(ClearReply::HeldAnnouncement { address, device });
    let messages = sent(&mut nodes);
    assert!(messages.iter().all(|message| !message.bytes.is_empty()));
    assert!(nodes[HOST].core.clear_reply.is_none());
}
