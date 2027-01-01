// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What ends a bootstrapping before it succeeds, on either side: a new session, a stop, a record that
//! could not be written; and what is left of its secrets then (format 7.1, 8.1, 8.5; `api.md` 5.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_codes::{CodeCloseReason, CodeSlot};
use super::bootstrap_exchange::{OWN_EXCHANGE, OwnPacket};
use super::bootstrap_requests::{
    AdmissionRequest, decode_admission_request, encode_admission_request, longest_admission_request_record,
};
use super::events::Event;
use super::names::{LogLevel, RecordKind, Role, Rule, StopReason, StoreOperation};
use super::store::{StoreContent, StoreQueue};
use super::transmit::Destination;
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, Passed, collect, fill_events, memories};
use super::unit_session_support::{START, poll_message};
use super::unit_state::{AskedAgain, host_line_message};
use super::unit_support::{Memory, Polled, Rounds, WriteLost, built_suites, every_part_of, first_suite, poll_record};
use super::{Core, KeyReference};
use crate::codec::{LineIndex, MessageKind, Number, PacketKind};
use crate::limits::SealCounter;
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The group state of the host when it bootstraps the device, and one that names it.
const SHOWN: Number = Number::of(2);
const NAMING: Number = Number::of(3);
/// The line of the device in it.
const NEW_LINE: LineIndex = LineIndex::of(1);

/// Whether `core` holds no exchange and no byte of one.
fn holds_no_exchange(core: &Core<'_>) -> bool {
    core.exchange_slots().all(|slot| core.exchange(slot).is_none())
        && core.areas.exchange_bytes.iter().all(|byte| *byte == 0)
}

/// Whether `core` holds no byte of a code it began with.
fn holds_no_code(core: &Core<'_>) -> bool {
    core.bootstrapping.is_none() && core.areas.own_code.iter().all(|byte| *byte == 0)
}

/// Confirms every record of `node`, those of `kind` as not written; whether there was one.
fn store_without(node: &mut Node<'_>, disk: &mut Disk, kind: RecordKind) -> bool {
    let mut failed = false;
    while let Some(polled) = poll_record(&mut node.core) {
        let status = if polled.kind == kind { Status::StorageFailed } else { Status::Ok };
        node.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        if status == Status::Ok {
            disk.apply(polled);
        } else {
            failed = true;
        }
    }
    failed
}

#[test]
fn a_new_session_of_the_host_ends_the_exchanges_and_keeps_the_codes() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    assert!(!holds_no_exchange(&nodes[HOST].core));
    nodes[HOST].core.start_session(START).unwrap();
    assert!(holds_no_exchange(&nodes[HOST].core));
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Err(Rule::BootstrappingCode));
    // The code is open still.
    start(&mut nodes[NEW], &code);
    settle_on(&mut nodes, &mut disks);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

#[test]
fn a_session_announced_before_the_request_is_made_is_forgotten_with_its_exchange() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    // The acknowledgement is lost; the announcement beside it comes.
    let device = nodes[NEW].device();
    let sent = sent(&mut nodes);
    let announced = sent.iter().find(|message| kind_of(&message.bytes) == MessageKind::AddressedSessionAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announced.unwrap().bytes), Ok(()));
    assert!(nodes[HOST].core.peer_slot(device.as_bytes()).is_some());
    nodes[HOST].core.start_session(START).unwrap();
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    assert!(nodes[HOST].core.peer_slot(device.as_bytes()).is_none());
}

#[test]
fn a_session_begun_without_the_code_ends_the_bootstrapping_of_a_new_device() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    for kind in [MessageKind::NewDeviceAnnouncement, MessageKind::BootstrapDeviceAnnouncement] {
        start(&mut nodes[NEW], &code);
        message_of_bootstrapping(&mut nodes, NEW, kind);
        nodes[NEW].core.start_session(START).unwrap();
        assert!(holds_no_code(&nodes[NEW].core), "{kind:?}");
        assert!(holds_no_exchange(&nodes[NEW].core), "{kind:?}");
        store_on(&mut nodes[NEW], &mut disks[NEW]);
        // It announces nothing, now or later.
        assert!(poll_message(&mut nodes[NEW].core).is_none());
        assert_eq!(nodes[NEW].core.own_repeat_time(), None);
    }
}

#[test]
fn a_stop_leaves_nothing_of_a_bootstrapping() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    for node in [HOST, NEW] {
        nodes[node].core.stop(StopReason::OwnKeyCopied).unwrap();
        assert!(holds_no_exchange(&nodes[node].core));
        assert!(holds_no_code(&nodes[node].core));
        assert!(nodes[node].core.code_table.iter().all(CodeSlot::is_free));
    }
}

#[test]
fn a_host_that_is_one_no_longer_forgets_its_codes_and_exchanges() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    let host = &mut nodes[HOST].core;
    assert!(!holds_no_exchange(host) && !host.code_table.iter().any(CodeSlot::is_free));
    host.stop_bootstrapping_devices();
    assert!(holds_no_exchange(host) && host.code_table.iter().all(CodeSlot::is_free));
}

#[test]
fn a_record_of_an_admission_request_that_failed_is_asked_for_again_with_the_same_bytes() {
    for again in AskedAgain::ALL {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
        let acknowledgement = sent(&mut nodes).swap_remove(0);
        assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement.bytes), Ok(()));
        let failed = poll_record(&mut nodes[HOST].core).unwrap();
        assert_eq!((failed.operation, failed.kind), (StoreOperation::Write, RecordKind::AdmissionRequest));
        nodes[HOST].core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
        assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
        assert!(poll_record(&mut nodes[HOST].core).is_none());
        again.call(&mut nodes[HOST].core);
        store_on(&mut nodes[HOST], &mut disks[HOST]);
        let written = disks[HOST].records.iter().find(|(kind, _, _)| *kind == RecordKind::AdmissionRequest).unwrap();
        assert_eq!((written.1, &written.2), (failed.index, &failed.bytes), "{again:?}");
        let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
        nodes[HOST].take_events();
        // The same for its deletion.
        nodes[HOST].core.drop_admission_request(&number).unwrap();
        assert!(store_without(&mut nodes[HOST], &mut disks[HOST], RecordKind::AdmissionRequest));
        assert!(disks[HOST].holds(RecordKind::AdmissionRequest));
        assert!(poll_record(&mut nodes[HOST].core).is_none());
        again.call(&mut nodes[HOST].core);
        store_on(&mut nodes[HOST], &mut disks[HOST]);
        assert!(!disks[HOST].holds(RecordKind::AdmissionRequest), "{again:?}");
    }
}

#[test]
fn the_record_of_the_group_state_shown_whose_deletion_failed_is_deleted_as_time_passes_or_in_the_next_session() {
    for again in AskedAgain::ALL {
        deletes_the_group_state_shown_after_a_failure(again);
    }
}

/// A group member whose deletion of the group state shown fails, and is asked for again as `asked` says.
fn deletes_the_group_state_shown_after_a_failure(asked: AskedAgain) {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let message = host_line_message(&naming_new_device(&nodes, NAMING), NEW_LINE);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &message), Ok(()));
    let mut rounds = Rounds::default();
    while store_without(&mut nodes[NEW], &mut disks[NEW], RecordKind::ShownGroupState) {
        rounds.begin();
    }
    assert!(disks[NEW].holds(RecordKind::ShownGroupState));
    assert_eq!(nodes[NEW].core.state().role, Role::Member);
    let failed = disks[NEW].clone();
    asked.call(&mut nodes[NEW].core);
    nodes[NEW].take_events();
    let deleted = |records: &[RecordKind]| records.iter().filter(|kind| **kind == RecordKind::ShownGroupState).count();
    assert_eq!(deleted(&store_on(&mut nodes[NEW], &mut disks[NEW])), 1);
    assert!(!disks[NEW].holds(RecordKind::ShownGroupState));
    // Once: no later session deletes it.
    nodes[NEW].core.start_session(START).unwrap();
    assert_eq!(deleted(&store_on(&mut nodes[NEW], &mut disks[NEW])), 0);
    // Also in the first session after a restart.
    disks[NEW] = failed;
    nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    assert!(!disks[NEW].holds(RecordKind::ShownGroupState));
}

#[test]
fn an_answer_goes_to_the_address_the_last_message_came_from() {
    let mut memories = memories(&bootstrap_config(), PAIR + 1);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let (moved, first) = (nodes[OTHER].address, nodes[NEW].address);
    let from_host = |nodes: &mut [Node<'_>]| collect(&mut nodes[..=HOST]).swap_remove(0);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    for (from, address) in [(OTHER, moved), (NEW, first)] {
        assert_eq!(deliver(&mut nodes, HOST, from, &announcement.bytes), Ok(()));
        assert_eq!(from_host(&mut nodes).destination, Destination::Reply { address });
    }
    let again = repeated(&mut nodes);
    assert_eq!(deliver_all(&mut nodes, &again), []);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, OTHER, &answer.bytes), Ok(()));
    assert_eq!(from_host(&mut nodes).destination, Destination::Reply { address: moved });
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Err(Rule::Once));
    let packet = from_host(&mut nodes);
    assert_eq!(packet.destination, Destination::Reply { address: first });
    // The device has another address of the host by now.
    assert_eq!(deliver(&mut nodes, NEW, OTHER, &packet.bytes), Ok(()));
    store_all(&mut nodes[NEW]);
    let acknowledgement = collect(&mut nodes[..=NEW]).swap_remove(0);
    assert_eq!(kind_of(&acknowledgement.bytes), MessageKind::Packet);
    assert_eq!(acknowledgement.destination, Destination::Reply { address: moved });
    // The same packet a second time counts no more, and the log says what it was.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Err(Rule::Once));
    assert_eq!(nodes[NEW].core.last_error().unwrap().packet_kind, u32::from(PacketKind::Bootstrap.value()));
}

/// The new device of `nodes` answered by its host up to the first acknowledgement.
fn acknowledged(nodes: &mut [Node<'_>]) -> Vec<u8> {
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(nodes, NEW, HOST, &packet.bytes), Ok(()));
    store_all(&mut nodes[NEW]);
    collect(&mut nodes[..=NEW]).swap_remove(0).bytes
}

/// How many sessions of `device` the core holds.
fn peers_of(core: &Core<'_>, device: KeyReference) -> usize {
    core.peer_table.iter().filter(|entry| entry.peer.as_ref().is_some_and(|peer| peer.device == device)).count()
}

/// How many of the records waiting in `node` are of an admission request.
fn requests_stored(node: &mut Node<'_>) -> usize {
    store_all(node).iter().filter(|polled| polled.kind == RecordKind::AdmissionRequest).count()
}

#[test]
fn the_record_of_a_request_is_written_and_deleted_once() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let acknowledgement = acknowledged(&mut nodes);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
    // One more acknowledgement while the record is written.
    let polled = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(polled.kind, RecordKind::AdmissionRequest);
    let exchange = nodes[NEW].core.exchange_mut(OWN_EXCHANGE);
    exchange.unwrap().packet = OwnPacket::Owed;
    let again = collect(&mut nodes[..=NEW]).swap_remove(0);
    assert_eq!(kind_of(&again.bytes), MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &again.bytes), Err(Rule::Once));
    nodes[HOST].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(requests_stored(&mut nodes[HOST]), 0);
    let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
    let device = nodes[NEW].device();
    assert_eq!(peers_of(&nodes[HOST].core, device), 1);
    nodes[HOST].core.drop_admission_request(&number).unwrap();
    assert_eq!(peers_of(&nodes[HOST].core, device), 0);
    // The core goes on before the deletion is polled.
    nodes[HOST].take_events();
    assert_eq!(requests_stored(&mut nodes[HOST]), 1);
}

#[test]
fn a_request_waits_for_a_place_among_the_records_and_the_events() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let acknowledgement = acknowledged(&mut nodes);
    nodes[HOST].take_events();
    while nodes[HOST].core.poll_log().unwrap().is_some() {}
    while StoreQueue::has_room(nodes[HOST].core.store_table, 1) {
        nodes[HOST].core.queue_record(StoreContent::Group).unwrap();
    }
    assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
    fill_events(&mut nodes[HOST].core);
    assert_eq!(requests_stored(&mut nodes[HOST]), 1);
    let held = |event: &Event| matches!(event, Event::AdmissionRequestHeld { .. });
    assert!(!nodes[HOST].events.iter().any(held));
    while let Some(record) = nodes[HOST].core.poll_log().unwrap() {
        assert_ne!(record.level, LogLevel::Error, "{record:?}");
    }
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events.iter().filter(|event| held(event)).count(), 1);
}

#[test]
fn a_host_that_takes_the_group_closure_ends_a_request_it_has_not_reported() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, group) = pair_on_disks(&mut memories, SHOWN);
    let new = nodes[NEW].device();
    let acknowledgement = acknowledged(&mut nodes);
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    // The record of the request fails, to be written again in the next session; the group closure comes
    // before that.
    assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
    let polled = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(polled.kind, RecordKind::AdmissionRequest);
    nodes[HOST].core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert_eq!(deliver(&mut nodes, HOST, NEW, &group.group_closure()), Ok(()));
    let mut rounds = Rounds::default();
    while !store_all(&mut nodes[HOST]).is_empty() {
        rounds.begin();
        nodes[HOST].take_events();
    }
    assert_eq!(nodes[HOST].core.state().role, Role::HostAfterClosure);
    // The host bootstraps no device after the group closure (format 6.6): the application is told of
    // no request, none is held, and nothing goes to the new device.
    assert!(!nodes[HOST].events.iter().any(|event| matches!(event, Event::AdmissionRequestHeld { .. })));
    assert!(!nodes[HOST].core.holds_requests());
    assert_eq!(peers_of(&nodes[HOST].core, new), 0);
    let to_new = |sent: &Passed| matches!(sent.destination, Destination::Device { device, .. } if device == new);
    assert!(!collect(&mut nodes[..=HOST]).iter().any(to_new));
}

#[test]
fn a_host_that_takes_the_group_closure_deletes_its_requests_and_closes_its_codes_first() {
    for table_is_full in [false, true] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _, group) = pair_on_disks(&mut memories, SHOWN);
        let new = nodes[NEW].device();
        bootstrap(&mut nodes, NEW);
        assert!(nodes[HOST].core.holds_requests());
        let (_, code_id) = issue(&mut nodes[HOST], None);
        nodes[HOST].take_events();
        nodes[HOST].events.clear();
        assert_eq!(deliver(&mut nodes, HOST, NEW, &group.group_closure()), Ok(()));
        if table_is_full {
            fill_events(&mut nodes[HOST].core);
        }
        let mut stored = store_all(&mut nodes[HOST]);
        nodes[HOST].take_events();
        stored.extend(store_all(&mut nodes[HOST]));
        nodes[HOST].take_events();
        assert_eq!(nodes[HOST].core.state().role, Role::HostAfterClosure);
        let ends: Vec<_> = nodes[HOST]
            .events
            .iter()
            .filter_map(|event| match event {
                Event::BootstrappingCodeClosed { code_id, reason, .. } => Some(Some((*code_id, *reason))),
                Event::GroupClosed => Some(None),
                _ => None,
            })
            .collect();
        assert_eq!(ends, [Some((code_id, CodeCloseReason::Revoked)), None], "{table_is_full}");
        assert!(nodes[HOST].core.code_table.iter().all(CodeSlot::is_free) && !nodes[HOST].core.holds_requests());
        let deleted = stored.iter().filter(|polled| polled.kind == RecordKind::AdmissionRequest);
        assert_eq!(deleted.map(|polled| polled.operation).collect::<Vec<_>>(), [StoreOperation::Delete]);
        assert_eq!(peers_of(&nodes[HOST].core, new), 0);
    }
}

#[test]
fn a_host_that_starts_after_the_group_closure_deletes_the_requests_given_back() {
    let config = bootstrap_config();
    let mut memories = memories(&config, PAIR);
    let mut again = Memory::new(&config, 0);
    let (nodes, disks, group) = pair_on_disks(&mut memories, SHOWN);
    let mut disk = disks[HOST].clone();
    let closure = group.group_closure_record(&group.group_closure());
    disk.put(
        vec![(RecordKind::AdmissionRequest, request_record(first_suite(), 0)), (RecordKind::GroupClosure, closure)],
        &config,
    );
    let mut node = disk.restart(&mut again, &nodes[HOST]);
    node.core.start_session(START).unwrap();
    assert!(!node.core.holds_requests());
    let records = store_all(&mut node);
    let deleted = records.iter().filter(|polled| polled.kind == RecordKind::AdmissionRequest);
    assert_eq!(deleted.map(|polled| polled.operation).collect::<Vec<_>>(), [StoreOperation::Delete]);
}

#[test]
fn an_exchange_whose_key_seals_no_further_packet_ends() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Ok(()));
    let slot = nodes[HOST].core.exchange_slots().find(|slot| nodes[HOST].core.exchange(*slot).is_some()).unwrap();
    let exchange = nodes[HOST].core.exchange_mut(slot).unwrap();
    exchange.keys.as_mut().unwrap().sealed = SealCounter::at(first_suite(), None, 0);
    assert!(poll_message(&mut nodes[HOST].core).is_none());
    assert!(holds_no_exchange(&nodes[HOST].core));
}

#[test]
fn the_host_greets_a_bootstrapped_device_once_its_request_is_written() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (device, address) = (nodes[NEW].device(), nodes[NEW].address);
    let acknowledgement = acknowledged(&mut nodes);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
    assert_eq!(peers_of(&nodes[HOST].core, device), 0);
    store_all(&mut nodes[HOST]);
    // The device has announced nothing to it yet.
    assert_eq!(peers_of(&nodes[HOST].core, device), 1);
    let first_message = collect(&mut nodes[..=HOST]).swap_remove(0);
    assert_eq!(kind_of(&first_message.bytes), MessageKind::AddressedSessionAnnouncement);
    assert_eq!(first_message.destination, Destination::Device { device, address });
}

#[test]
fn a_device_that_announced_itself_first_is_held_once() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let device = nodes[NEW].device();
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    let mut messages = sent(&mut nodes);
    // The acknowledgement comes last.
    messages.reverse();
    assert_eq!(deliver_all(&mut nodes, &messages), []);
    // A new session begun while the record is written forgets nothing of a device with a request.
    let polled = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(polled.kind, RecordKind::AdmissionRequest);
    assert_eq!(peers_of(&nodes[HOST].core, device), 1);
    nodes[HOST].core.start_session(START).unwrap();
    assert_eq!(peers_of(&nodes[HOST].core, device), 1);
    nodes[HOST].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    settle_all(&mut nodes);
    assert_eq!(peers_of(&nodes[HOST].core, device), 1);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

#[test]
fn two_devices_are_bootstrapped_beside_each_other() {
    let mut memories = memories(&bootstrap_config(), PAIR + 1);
    let (mut nodes, _) = host_and_new(&mut memories);
    let codes = [NEW, OTHER].map(|node| {
        let (code, code_id) = issue(&mut nodes[HOST], None);
        start(&mut nodes[node], &code);
        code_id
    });
    assert_eq!(codes, [1, 2]);
    let announcements = sent(&mut nodes);
    // Each of the new devices hears the other one too, which is nothing to it.
    let discarded = deliver_all(&mut nodes, &announcements);
    assert_eq!(discarded, [(OTHER, Rule::None), (NEW, Rule::None)]);
    // The answers of the host, those of the devices, the bootstrap packets.
    for kind in [MessageKind::BootstrapHostAnnouncement, MessageKind::BootstrapDeviceAnnouncement, MessageKind::Packet]
    {
        let messages = sent(&mut nodes);
        assert_eq!(messages.iter().map(|message| kind_of(&message.bytes)).collect::<Vec<_>>(), [kind; PAIR]);
        assert_eq!(deliver_all(&mut nodes, &messages), []);
    }
    let acknowledgements = sent(&mut nodes);
    // The second goes on while the first is done with.
    let is_first = |message: &Passed| message.from == NEW && kind_of(&message.bytes) == MessageKind::Packet;
    let (first, others): (Vec<_>, Vec<_>) = acknowledgements.into_iter().partition(is_first);
    assert_eq!(deliver_all(&mut nodes, &first), []);
    store_all(&mut nodes[HOST]);
    assert_eq!(deliver_all(&mut nodes, &others), []);
    assert_eq!(settle_all(&mut nodes).1, []);
    for (position, node) in [(0, NEW), (1, OTHER)] {
        assert_eq!(nodes[HOST].core.admission_request(position).unwrap().device, nodes[node].device());
        assert_eq!(nodes[node].core.state().role, Role::NewDevice);
    }
    // A number is never that of an earlier code.
    nodes[HOST].take_events();
    assert_eq!(issue(&mut nodes[HOST], None).1, 3);
}

#[test]
fn a_host_that_is_one_no_longer_keeps_nothing_of_a_request_being_written() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let acknowledgement = acknowledged(&mut nodes);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
    assert!(!holds_no_exchange(&nodes[HOST].core));
    nodes[HOST].core.delete_admission_requests();
    assert!(holds_no_exchange(&nodes[HOST].core));
    nodes[HOST].take_events();
    let records = store_all(&mut nodes[HOST]);
    let of_requests = records.iter().filter(|polled| polled.kind == RecordKind::AdmissionRequest);
    assert_eq!(of_requests.map(|polled| polled.operation).collect::<Vec<_>>(), [StoreOperation::Delete]);
}

#[test]
fn the_deletion_of_a_request_waits_until_the_writing_of_its_record_ended() {
    for result in [Status::Ok, Status::StorageFailed] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
        let acknowledgement = acknowledged(&mut nodes);
        assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
        let host = &mut nodes[HOST];
        let written = poll_record(&mut host.core).unwrap();
        assert_eq!((written.kind, written.operation), (RecordKind::AdmissionRequest, StoreOperation::Write));
        host.core.delete_admission_requests();
        host.take_events();
        assert_eq!(requests_stored(host), 0, "the record is being written");
        host.core.confirm_store(written.store_id, result.value(), 0).unwrap();
        host.take_events();
        let records = store_all(host);
        let deleted = records.iter().find(|polled| polled.kind == RecordKind::AdmissionRequest).unwrap();
        assert_eq!((deleted.operation, deleted.index), (StoreOperation::Delete, written.index));
    }
}

/// The code numbers of the admission requests of the host that starts with the records on `disk`.
fn requests_after_start(disk: &Disk, before: &Node<'_>) -> Vec<Vec<u8>> {
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut disk = disk.clone();
    let mut node = disk.restart(&mut memory, before);
    start_on(&mut node, &mut disk).unwrap();
    let held = (0..).map_while(|position| node.core.admission_request(position).ok());
    held.map(|request| request.code_number.to_vec()).collect()
}

#[test]
fn a_request_written_or_deleted_though_reported_failed_is_held_once_or_no_more_after_a_start() {
    for ends_unwritten in [false, true] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        let acknowledgement = acknowledged(&mut nodes);
        assert_eq!(deliver(&mut nodes, HOST, NEW, &acknowledgement), Ok(()));
        let (host, disk) = (&mut nodes[HOST], &mut disks[HOST]);
        let does_as_failed = |host: &mut Node<'_>, disk: &mut Disk, operation| {
            let polled = poll_record(&mut host.core).unwrap();
            assert_eq!((polled.operation, polled.kind), (operation, RecordKind::AdmissionRequest));
            host.core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
            disk.apply(polled);
        };
        does_as_failed(host, disk, StoreOperation::Write);
        let held = requests_after_start(disk, host);
        assert_eq!(held.len(), 1);
        if ends_unwritten {
            // The core never heard that the record is there.
            host.core.delete_admission_requests();
        } else {
            host.core.handle_timeout(START).unwrap();
            store_on(host, disk);
            assert_eq!(host.core.admission_request(0).unwrap().code_number, held[0]);
            assert_eq!(requests_after_start(disk, host), held);
            host.core.drop_admission_request(&held[0]).unwrap();
        }
        host.take_events();
        does_as_failed(host, disk, StoreOperation::Delete);
        assert!(requests_after_start(disk, host).is_empty());
        host.core.handle_timeout(START).unwrap();
        // The core asks again for the deletion, which finds no record.
        assert!(store_on(host, disk).contains(&RecordKind::AdmissionRequest));
        assert!(requests_after_start(disk, host).is_empty());
    }
}

#[test]
fn the_host_takes_no_session_of_a_device_that_has_not_answered_it() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let device = nodes[NEW].device();
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    let sent = sent(&mut nodes);
    let announced = sent.iter().find(|message| kind_of(&message.bytes) == MessageKind::AddressedSessionAnnouncement);
    let slot = nodes[HOST].core.exchange_slots().find(|slot| nodes[HOST].core.exchange(*slot).is_some()).unwrap();
    // As the exchange is before the answer of the device: the host has not bootstrapped it, and
    // answers as any device its group state does not name (format 7.6).
    nodes[HOST].core.exchange_mut(slot).unwrap().keys = None;
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announced.unwrap().bytes), Ok(()));
    assert_eq!(peers_of(&nodes[HOST].core, device), 0);
    let mut answers = core::iter::from_fn(|| poll_message(&mut nodes[HOST].core));
    assert!(answers.any(|answer| kind_of(&answer.bytes) == MessageKind::KeyNotInGroup));
}

#[test]
fn a_session_begun_before_the_host_answers_keeps_the_group_state_being_written() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let message = host_line_message(&naming_new_device(&nodes, NAMING), NEW_LINE);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &message), Ok(()));
    assert!(nodes[NEW].core.bootstrapping.is_some());
    nodes[NEW].core.start_session(START).unwrap();
    assert!(nodes[NEW].core.bootstrapping.is_none());
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let state = nodes[NEW].core.state();
    assert_eq!((state.role, state.group_state_number), (Role::Member, Some(NAMING)));
}

/// The sets of records that wait together, at most, for the first group state of a new device.
const MOST_SETS: usize = 16;

/// The new device of a pair, bootstrapped, takes the group state that names it. Of the set `set` of the
/// records that wait together for it, the part that `kept` names is written and the rest lost as `lost`
/// says, or all of it without `kept`; then the device starts again, which must pass. How many records the
/// set has, and what the device is.
fn new_device_after_part(set: usize, kept: Option<(&[bool], WriteLost)>) -> (usize, (Role, Option<Number>)) {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let message = host_line_message(&naming_new_device(&nodes, NAMING), NEW_LINE);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &message), Ok(()));
    let (new, disk) = (&mut nodes[NEW], &mut disks[NEW]);
    let mut waiting: Vec<Polled> = Vec::new();
    for _ in 0..=set {
        for polled in waiting.drain(..) {
            new.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            disk.apply(polled);
        }
        new.take_events();
        waiting.extend(core::iter::from_fn(|| poll_record(&mut new.core)));
    }
    let size = waiting.len();
    let whole = vec![true; size];
    let (kept, lost) = kept.unwrap_or((&whole, WriteLost::Failed));
    for (polled, kept) in waiting.into_iter().zip(kept) {
        if let Some(status) = lost.reported(*kept) {
            new.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        }
        if lost.is_done(*kept) {
            disk.apply(polled);
        }
    }
    if lost.goes_on() {
        store_on(new, disk);
    }
    let case = format!("set {set}, written {kept:?}, {lost:?}");
    let mut node = disk.try_restart(&mut again, new).unwrap_or_else(|status| panic!("{case}: {status:?}"));
    assert_eq!(start_on(&mut node, disk), Ok(()), "{case}");
    let state = node.core.state();
    (size, (state.role, state.group_state_number))
}

#[test]
fn a_new_device_starts_with_any_part_of_the_records_of_its_first_group_state() {
    let sizes: Vec<_> =
        (0..MOST_SETS).map(|set| new_device_after_part(set, None).0).take_while(|size| *size > 0).collect();
    assert!(sizes.iter().any(|records| *records > 1) && sizes.len() < MOST_SETS, "{sizes:?}");
    for (set, size) in sizes.iter().enumerate().filter(|(_, size)| **size > 1) {
        let parts = every_part_of(*size).into_iter().flat_map(|part| WriteLost::ALL.map(|lost| (part.clone(), lost)));
        for (part, lost) in parts {
            let (_, (role, number)) = new_device_after_part(set, Some((&part, lost)));
            let admitted = (role, number) == (Role::Member, Some(NAMING));
            assert!(admitted || role == Role::NewDevice, "set {set} {part:?} {lost:?}: {role:?} {number:?}");
        }
    }
}

#[test]
fn a_request_given_back_without_a_place_among_those_of_the_core_is_refused() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let bytes = disks[HOST].bytes_mut(RecordKind::AdmissionRequest).clone();
    let length = u64::try_from(bytes.len()).unwrap();
    let mut core = again.core(bootstrap_config());
    let loaded = core.load_record(RecordKind::AdmissionRequest.value(), TEST_REQUESTS, length, 0, &bytes);
    assert_eq!(loaded, Err(Status::InvalidRecord));
}

/// The place in the order of bootstrapping that two records of an earlier library can both have.
const PLACE_OF_BOTH: u32 = 0;

/// The record `record` of an admission request with the place `order` in the order of bootstrapping.
fn at_place(record: &[u8], order: u32) -> Vec<u8> {
    let config = bootstrap_config();
    let request = AdmissionRequest { order, ..decode_admission_request(record, &config).unwrap() };
    let mut placed = vec![0; longest_admission_request_record(request.suite)];
    let length = encode_admission_request(&request, &mut placed).unwrap();
    placed.truncate(length);
    placed
}

#[test]
fn a_host_starts_with_two_requests_of_one_place_in_the_order_and_takes_them_by_index() {
    let suite = first_suite();
    // Which of the two devices has its record under the first index.
    for devices in [[0, 1], [1, 0]] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        let records = devices.map(|device| at_place(&request_record(suite, device), PLACE_OF_BOTH));
        for (index, record) in (0..).zip(&records) {
            disks[HOST].records.push((RecordKind::AdmissionRequest, index, record.clone()));
        }
        nodes[HOST] = disks[HOST].try_restart(&mut again, &nodes[HOST]).unwrap();
        start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
        settle_on(&mut nodes, &mut disks);
        for (position, record) in (0..).zip(&records) {
            let request = decode_admission_request(record, &bootstrap_config()).unwrap();
            let held = nodes[HOST].core.admission_request(position).unwrap();
            assert_eq!((held.code_number, held.device_key), (request.code_number, request.device_key), "{devices:?}");
        }
        assert_eq!(nodes[HOST].core.admission_request(TEST_REQUESTS), Err(Status::Empty), "{devices:?}");
        // The group owner refuses the first; the next device bootstrapped stands after the one that stays.
        let first = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
        nodes[HOST].core.drop_admission_request(&first).unwrap();
        settle_on(&mut nodes, &mut disks);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        settle_on(&mut nodes, &mut disks);
        let stays = decode_admission_request(&records[1], &bootstrap_config()).unwrap().device_key.to_vec();
        assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device_key, stays, "{devices:?}");
        assert_eq!(nodes[HOST].core.admission_request(1).unwrap().device, nodes[NEW].device(), "{devices:?}");
        let mut orders = orders_on(&disks[HOST]);
        orders.sort_unstable();
        assert_eq!(orders, [PLACE_OF_BOTH, PLACE_OF_BOTH + 1], "{devices:?}");
    }
}

#[test]
fn a_request_of_another_suite_is_no_record_of_the_host() {
    let suite = first_suite();
    for other in built_suites().into_iter().filter(|other| *other != suite) {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (nodes, disks, _) = pair_on_disks(&mut memories, SHOWN);
        let mut disk = disks[HOST].clone();
        disk.put(vec![(RecordKind::AdmissionRequest, request_record(other, 0))], &bootstrap_config());
        let mut node = disk.restart(&mut again, &nodes[HOST]);
        assert_eq!(node.core.start_session(START), Err(Status::InvalidRecord));
        assert_eq!(node.core.last_error().unwrap().rule, Rule::CipherSuite);
        assert_eq!(node.core.start_session(START), Err(Status::WrongState), "the core goes no further");
    }
}

#[test]
fn a_host_takes_back_every_admission_request_in_the_place_of_its_index() {
    let suite = first_suite();
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (nodes, disks, _) = pair_on_disks(&mut memories, SHOWN);
    let mut disk = disks[HOST].clone();
    // The later request stands under the first index.
    for (index, order) in [(0, 1), (1, 0)] {
        disk.records.push((RecordKind::AdmissionRequest, index, request_record(suite, order)));
    }
    let mut node = disk.restart(&mut again, &nodes[HOST]);
    node.core.start_session(START).unwrap();
    for (position, order) in [(0, 0), (1, 1)] {
        let record = request_record(suite, order);
        let request = decode_admission_request(&record, &bootstrap_config()).unwrap();
        let held = node.core.admission_request(position).unwrap();
        assert_eq!((held.code_number, held.device_key), (request.code_number, request.device_key), "{position}");
    }
}

/// What becomes of the deletion of the record of a request: the application could not delete it, or the
/// power failed before it did.
#[derive(Clone, Copy, Debug)]
enum DeletionLost {
    Failed,
    PowerLost,
}

/// Writes every record of the host of `nodes` to its disk but the deletion of an admission request, which
/// goes as `lost` says; whether there was such a deletion.
fn store_but_deletion(nodes: &mut [Node<'_>], disks: &mut [Disk], lost: DeletionLost) -> bool {
    let (host, disk) = (&mut nodes[HOST], &mut disks[HOST]);
    let mut kept = false;
    while let Some(polled) = poll_record(&mut host.core) {
        if (polled.kind, polled.operation) == (RecordKind::AdmissionRequest, StoreOperation::Delete) {
            kept = true;
            if matches!(lost, DeletionLost::Failed) {
                host.core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
            }
        } else {
            host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            disk.apply(polled);
        }
    }
    kept
}

/// The places in the order of bootstrapping of the admission requests on `disk`.
fn orders_on(disk: &Disk) -> Vec<u32> {
    let of_requests = disk.records.iter().filter(|(kind, _, _)| *kind == RecordKind::AdmissionRequest);
    of_requests.map(|(_, _, bytes)| decode_admission_request(bytes, &bootstrap_config()).unwrap().order).collect()
}

/// A host with the records of two admission requests on its disk: that of a device the group owner
/// refused, whose deletion was lost as `lost` says, and that of a device bootstrapped after it.
fn host_with_a_record_left(memories: &mut [Memory], lost: DeletionLost) -> (Vec<Node<'_>>, Vec<Disk>) {
    let (mut nodes, mut disks, _) = pair_on_disks(memories, SHOWN);
    bootstrap_on(&mut nodes[..=NEW], &mut disks[..=NEW]);
    let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
    nodes[HOST].core.drop_admission_request(&number).unwrap();
    nodes[HOST].take_events();
    assert!(store_but_deletion(&mut nodes, &mut disks, lost));
    // The next device is bootstrapped; the device refused is not heard of again.
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[OTHER], &code);
    let mut rounds = Rounds::default();
    loop {
        rounds.begin();
        store_but_deletion(&mut nodes, &mut disks, lost);
        store_on(&mut nodes[OTHER], &mut disks[OTHER]);
        let messages: Vec<_> = collect(&mut nodes).into_iter().filter(|message| message.from != NEW).collect();
        for node in &mut nodes {
            node.take_events();
        }
        if messages.is_empty() {
            break;
        }
        for message in &messages {
            let to = if message.from == HOST { OTHER } else { HOST };
            let _ = deliver(&mut nodes, to, message.from, &message.bytes);
        }
    }
    assert_eq!(nodes[OTHER].core.state().role, Role::NewDevice);
    (nodes, disks)
}

#[test]
fn a_host_starts_with_the_record_of_a_request_whose_deletion_was_lost_beside_a_later_one() {
    for lost in [DeletionLost::Failed, DeletionLost::PowerLost] {
        let mut memories = memories(&bootstrap_config(), PAIR + 1);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks) = host_with_a_record_left(&mut memories, lost);
        let mut orders = orders_on(&disks[HOST]);
        assert_eq!(orders.len(), PAIR, "{lost:?}");
        orders.dedup();
        assert_eq!(orders.len(), PAIR, "{lost:?}: no two records have one place in the order");
        nodes[HOST] = disks[HOST].try_restart(&mut again, &nodes[HOST]).unwrap();
        start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
        let other = nodes[OTHER].device();
        let held = (0..TEST_REQUESTS).filter_map(|position| nodes[HOST].core.admission_request(position).ok());
        assert!(held.map(|request| request.device).any(|device| device == other), "{lost:?}");
    }
}

#[test]
fn a_request_made_after_a_restart_stands_after_those_given_back() {
    let mut memories = memories(&bootstrap_config(), PAIR + 1);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes[..=NEW], &mut disks[..=NEW]);
    nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    settle_on(&mut nodes, &mut disks);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[OTHER], &code);
    settle_on(&mut nodes, &mut disks);
    for (position, node) in [(0, NEW), (1, OTHER)] {
        assert_eq!(nodes[HOST].core.admission_request(position).unwrap().device, nodes[node].device());
    }
    let mut orders = orders_on(&disks[HOST]);
    orders.sort_unstable();
    assert_eq!(orders, [0, 1]);
}

#[test]
fn a_host_given_back_the_last_place_in_the_order_takes_no_request_after_it() {
    let suite = first_suite();
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let record = at_place(&request_record(suite, 0), u32::MAX);
    disks[HOST].records.push((RecordKind::AdmissionRequest, 0, record));
    nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    settle_on(&mut nodes, &mut disks);
    // No device is answered whose request could not be made.
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let (announcement, _) = sent_announcement(&mut nodes);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement), Err(Rule::Capacity));
    assert_eq!(orders_on(&disks[HOST]), [u32::MAX]);
}

/// The announcement the new device sends, and how many messages went beside it.
fn sent_announcement(nodes: &mut [Node<'_>]) -> (Vec<u8>, usize) {
    let (message, others) = round_with(nodes, NEW, MessageKind::NewDeviceAnnouncement);
    (message.bytes, others.len())
}

/// The events of an admission request held that `node` reported since this was last asked: the code numbers.
fn requests_told(node: &mut Node<'_>) -> Vec<KeyReference> {
    node.take_events();
    let told = |event: Event| match event {
        Event::AdmissionRequestHeld { code_number, .. } => Some(code_number),
        _ => None,
    };
    node.events.drain(..).filter_map(told).collect()
}

#[test]
fn every_start_tells_of_each_request_given_back_once() {
    let suite = first_suite();
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    // Under the indexes the other way round than in the order.
    let records = [1, 0].map(|order| request_record(suite, order));
    for (index, record) in (0..).zip(&records) {
        disks[HOST].records.push((RecordKind::AdmissionRequest, index, record.clone()));
    }
    nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
    fill_events(&mut nodes[HOST].core);
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    let in_order: Vec<KeyReference> = records
        .iter()
        .rev()
        .map(|record| decode_admission_request(record, &bootstrap_config()).unwrap().code_number)
        .map(|number| KeyReference::new(number).unwrap())
        .collect();
    assert_eq!(requests_told(&mut nodes[HOST]), in_order);
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    assert_eq!(requests_told(&mut nodes[HOST]), [], "not for another session");
}

#[test]
fn of_requests_given_back_with_one_code_number_the_latest_stays_alone() {
    let suite = first_suite();
    for (orders, stays) in [([0, 1], Some(1)), ([1, 0], Some(0)), ([1, 1], None)] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        let records = [0, 1].map(|device| request_record(suite, device));
        let number = decode_admission_request(&records[0], &bootstrap_config()).unwrap().code_number.to_vec();
        for ((index, record), order) in (0..).zip(&records).zip(orders) {
            let config = bootstrap_config();
            let read = decode_admission_request(record, &config).unwrap();
            let request = AdmissionRequest { order, code_number: &number, ..read };
            let mut numbered = vec![0; longest_admission_request_record(suite)];
            let length = encode_admission_request(&request, &mut numbered).unwrap();
            numbered.truncate(length);
            disks[HOST].records.push((RecordKind::AdmissionRequest, index, numbered));
        }
        nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
        start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
        let told = requests_told(&mut nodes[HOST]);
        assert_eq!(told.len(), usize::from(stays.is_some()), "{orders:?}");
        store_on(&mut nodes[HOST], &mut disks[HOST]);
        let host = &nodes[HOST].core;
        let held = host.admission_request(0).ok().map(|request| request.device_key.to_vec());
        let latest = stays.map(|index: usize| {
            decode_admission_request(&records[index], &bootstrap_config()).unwrap().device_key.to_vec()
        });
        assert_eq!(held, latest, "{orders:?}");
        assert_eq!(host.admission_request(1), Err(Status::Empty));
        assert_eq!(orders_on(&disks[HOST]).len(), usize::from(stays.is_some()), "{orders:?}");
    }
}

#[test]
fn a_request_refused_whose_record_stayed_is_a_request_again_after_a_restart() {
    for lost in [DeletionLost::Failed, DeletionLost::PowerLost] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        bootstrap_on(&mut nodes, &mut disks);
        let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
        nodes[HOST].core.drop_admission_request(&number).unwrap();
        nodes[HOST].take_events();
        assert!(store_but_deletion(&mut nodes, &mut disks, lost));
        assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty), "{lost:?}");
        // The record is all the host knows after a restart: the group owner refuses the device once more.
        nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
        start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
        assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device, nodes[NEW].device(), "{lost:?}");
        assert_eq!(requests_told(&mut nodes[HOST]).len(), 1, "{lost:?}: the group owner is asked again");
        nodes[HOST].core.drop_admission_request(&number).unwrap();
        store_on(&mut nodes[HOST], &mut disks[HOST]);
        assert!(!disks[HOST].holds(RecordKind::AdmissionRequest), "{lost:?}");
        assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty), "{lost:?}");
    }
}
