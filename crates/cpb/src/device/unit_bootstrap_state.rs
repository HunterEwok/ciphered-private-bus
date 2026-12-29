// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the core holds beside a bootstrapping changes only where the rules say so (format 7.3, 8.5, 9.6,
//! 9.10, 9.11, 11.2; `api.md` 2.6): the exchange that a packet is counted against, the group state a
//! device is owed, and what a core wiped or a host no longer one keeps.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::bootstrap_exchange::{OWN_EXCHANGE, OtherSide};
use super::log::KeyReference;
use super::names::{RecordKind, Rule};
use super::store::RecordPlace;
use super::unit_bootstrap_support::*;
use super::unit_group_support::Bytes;
use super::unit_manage_support::OwnerKeys;
use super::unit_packets_support::device_private;
use super::unit_pipes_support::{Node, collect, memories};
use super::unit_session_support::START;
use super::unit_support::{Memory, first_suite};
use crate::codec::{AnyMessage, MAX_TAIL_LENGTH, MessageKind, Number, OWN_MINOR_VERSION};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::tests::sign_signed;
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// A host, a new device and a group member.
const THREE: usize = 3;
/// The group state of the host when it bootstraps the device.
const SHOWN: Number = Number::of(2);
/// The byte in the middle of a packet header that is part of the key pointer.
const POINTER_AT: usize = 8;
/// A group state number that a device was shown.
const STATE_NUMBER: Number = Number::of(7);
/// The exchange of the first code of a host.
const FIRST_EXCHANGE: usize = 0;
/// The first position of the admission requests.
const FIRST_REQUEST: u32 = 0;

/// Whether `core` holds no exchange.
fn holds_no_exchange(core: &Core<'_>) -> bool {
    core.exchange_slots().all(|slot| core.exchange(slot).is_none())
}

/// Whether `value` is as in a core that did nothing yet.
fn is_new<T: Default + core::fmt::Debug>(value: &T) -> bool {
    format!("{value:?}") == format!("{:?}", T::default())
}

#[test]
fn a_wiped_core_holds_nothing_of_bootstrapping() {
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    issue(&mut nodes[HOST], None);
    for node in &mut nodes {
        node.take_events();
    }
    assert!(nodes[HOST].core.areas.admission_requests.iter().any(|byte| *byte != 0));
    assert!(nodes[HOST].core.request_table.iter().any(|slot| !is_new(slot)));
    nodes[HOST].core.polled_code_number = nodes[NEW].device();
    nodes[NEW] = disks[NEW].restart(&mut memory, &nodes[NEW]);
    assert!(nodes[NEW].core.shown_group_state.is_some());
    nodes[NEW].core.start_session(START).unwrap();
    assert_ne!(nodes[NEW].core.shown_record, RecordPlace::None);
    for node in &mut nodes {
        let core = &mut node.core;
        core.wipe().unwrap();
        assert!(core.areas.admission_requests.iter().all(|byte| *byte == 0));
        assert!(core.request_table.iter().all(is_new));
        assert_eq!(core.polled_code_number, KeyReference::default());
        assert_eq!((core.shown_group_state, core.shown_record), (None, RecordPlace::None));
        assert!(is_new(&core.codes));
        assert!(core.bootstrapping.is_none());
        assert!(holds_no_exchange(core));
    }
}

#[test]
fn a_core_dropped_without_a_wipe_leaves_nothing_in_its_tables_nor_in_its_areas() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    {
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        bootstrap_on(&mut nodes, &mut disks);
        issue(&mut nodes[HOST], None);
        let host = &nodes[HOST].core;
        assert!(host.peer_table.iter().any(|slot| !is_new(slot)), "the host holds a pipe");
        assert!(host.code_table.iter().any(|slot| !is_new(slot)), "the host holds a code");
        assert!(host.areas.device_private.iter().any(|byte| *byte != 0));
    }
    for memory in &memories {
        assert!(memory.bytes.iter().all(|byte| *byte == 0), "every area is zero");
        assert!(memory.store.iter().all(is_new) && memory.events.iter().all(is_new) && memory.log.iter().all(is_new));
        assert!(memory.peers.iter().all(is_new) && memory.addresses.iter().all(is_new));
        assert!(memory.copied.iter().all(is_new) && memory.taken_sessions.iter().all(is_new));
        assert!(memory.transfers.iter().all(is_new) && memory.queue.iter().all(is_new));
        assert!(memory.codes.iter().all(is_new), "no code stays");
        assert!(memory.exchanges.iter().all(is_new) && memory.requests.iter().all(is_new));
    }
}

#[test]
fn a_new_device_wiped_in_its_bootstrapping_holds_no_code() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    let new = &mut nodes[NEW].core;
    assert!(new.bootstrapping.is_some());
    new.wipe().unwrap();
    assert!(new.bootstrapping.is_none() && holds_no_exchange(new));
    assert!(new.areas.own_code.iter().all(|byte| *byte == 0));
}

#[test]
fn a_host_that_is_one_no_longer_ends_the_exchanges_and_their_sessions() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    let messages = sent(&mut nodes);
    let announced =
        messages.iter().find(|message| kind_of(&message.bytes) == MessageKind::AddressedSessionAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announced.unwrap().bytes), Ok(()));
    let device = nodes[NEW].device();
    let host = &mut nodes[HOST].core;
    assert!(!holds_no_exchange(host) && host.peer_slot(device.as_bytes()).is_some());
    host.stop_bootstrapping_devices();
    assert!(holds_no_exchange(host) && host.peer_slot(device.as_bytes()).is_none());
}

#[test]
fn a_group_created_on_a_new_device_ends_its_exchange() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    let new = &mut nodes[NEW].core;
    assert!(new.exchange(OWN_EXCHANGE).is_some());
    let keys = OwnerKeys::new();
    let suite = u32::from(first_suite().value());
    new.create_group(suite, keys.public(1), keys.public(PAIR)).unwrap();
    assert!(new.end_bootstrapping_for_change());
    assert!(new.exchange(OWN_EXCHANGE).is_none() && new.bootstrapping.is_none());
}

#[test]
fn a_packet_is_counted_against_the_exchange_its_pointer_names() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    let messages = sent(&mut nodes);
    let packet = messages.iter().find(|message| kind_of(&message.bytes) == MessageKind::Packet).unwrap();
    let failed = |node: &Node<'_>| {
        let slots = node.core.exchange_slots();
        let keys = slots.filter_map(|slot| node.core.exchange(slot)?.keys.as_ref()?.receive.as_ref());
        keys.map(|key| format!("{:?}", key.failed)).collect::<Vec<_>>()
    };
    let before = failed(&nodes[HOST]);
    assert_eq!(before.len(), 1);
    let mut other_pointer = packet.bytes.clone();
    other_pointer[POINTER_AT] = !other_pointer[POINTER_AT];
    assert_eq!(deliver(&mut nodes, HOST, NEW, &other_pointer), Err(Rule::PacketKey));
    assert_eq!(failed(&nodes[HOST]), before);
    let mut other_tag = packet.bytes.clone();
    let last = other_tag.last_mut().unwrap();
    *last = !*last;
    assert_eq!(deliver(&mut nodes, HOST, NEW, &other_tag), Err(Rule::PacketKey));
    assert_ne!(failed(&nodes[HOST]), before);
}

#[test]
fn a_device_is_owed_the_certificate_or_the_group_state_that_names_it() {
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, _) = host_new_and_member(&mut memories);
    let device = nodes[OTHER].device();
    let slot = nodes[HOST].core.peer_slot(device.as_bytes()).unwrap();
    let peer = nodes[HOST].core.peer_table[slot].peer.as_mut().unwrap();
    // One that has shown a group state that names it takes the certificate, and what it asked for stays.
    (peer.certificate_owed, peer.update_owed, peer.unnamed_from) = (false, Some(STATE_NUMBER), None);
    peer.owe_certificate();
    assert_eq!((peer.certificate_owed, peer.update_owed), (true, Some(STATE_NUMBER)));
    // One that has shown none yet gets the group state, and once that went, the certificate too.
    peer.unnamed_from = Some(STATE_NUMBER);
    peer.owe_certificate();
    assert_eq!((peer.certificate_owed, peer.update_owed), (false, Some(STATE_NUMBER)));
    peer.update_owed = None;
    peer.owe_certificate();
    assert_eq!((peer.certificate_owed, peer.update_owed), (true, Some(STATE_NUMBER)));
}

#[test]
fn the_host_sends_a_bootstrapped_device_no_host_line() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    for from in [NEW, HOST] {
        nodes[from].core.start_session(START).unwrap();
        let (kinds, discarded) = settle_on(&mut nodes, &mut disks);
        assert_eq!(discarded, []);
        assert!(kinds.iter().all(|(_, kind)| *kind != MessageKind::HostLine), "{kinds:?}");
        let device = nodes[NEW].device();
        let slot = nodes[HOST].core.peer_slot(device.as_bytes()).unwrap();
        let peer = nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap();
        assert_eq!(peer.host_line, super::peers::HostLineAnswer::NotOwed);
    }
}

#[test]
fn a_session_known_from_an_exchange_alone_is_not_sent_back() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    settle_all(&mut nodes);
    let (host, address) = (nodes[HOST].device(), nodes[HOST].address);
    let new = &mut nodes[NEW].core;
    let slot = new.peer_slot(host.as_bytes()).unwrap();
    let peer = new.peer_table[slot].peer.as_mut().unwrap();
    // As before the announcement of the host came.
    let length = core::mem::take(&mut peer.announcement_length);
    assert_ne!(length, 0);
    let _ = new.send_back(&address, slot, host);
    assert!(new.clear_reply.is_none());
    // Once it came, it goes back, unless the key of the host was copied.
    let peer = new.peer_table[slot].peer.as_mut().unwrap();
    peer.announcement_length = length;
    peer.marks.key_copied = true;
    let _ = new.send_back(&address, slot, host);
    assert!(new.clear_reply.is_none());
    new.peer_table[slot].peer.as_mut().unwrap().marks.key_copied = false;
    let _ = new.send_back(&address, slot, host);
    assert!(new.clear_reply.is_some());
}

#[test]
fn an_announcement_with_too_long_a_tail_is_not_taken() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, group) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    let answers = sent(&mut nodes);
    deliver_all(&mut nodes, &answers);
    let messages = sent(&mut nodes);
    let whole = messages
        .iter()
        .find(|message| message.from == HOST && kind_of(&message.bytes) == MessageKind::AddressedSessionAnnouncement)
        .unwrap();
    // The announcement as a later minor version writes it, with more fields after those of this
    // one than any version has.
    let suite = first_suite();
    let Ok(AnyMessage::AddressedSessionAnnouncement(mut read)) = AnyMessage::decode(&whole.bytes, suite) else {
        panic!()
    };
    (read.minor_version, read.tail) = (OWN_MINOR_VERSION + 1, &[1; MAX_TAIL_LENGTH + 1]);
    let mut content = Bytes::default();
    read.write_to_be_signed(suite, &mut content).unwrap();
    let crypto = suite_crypto(suite).unwrap();
    let mut signature = vec![0; suite.lengths().device_signature];
    let randomness = vec![1; crypto.private_lengths().signature(Signer::Device).randomness];
    let private = device_private(&nodes[HOST].core);
    let group = group.group();
    sign_signed(crypto, Signer::Device, &private, &group, &content.0, &randomness, &mut signature).unwrap();
    read.device_signature = &signature;
    let mut longer = Bytes::default();
    AnyMessage::AddressedSessionAnnouncement(read).encode(suite, &mut longer).unwrap();
    assert_eq!(deliver(&mut nodes, NEW, HOST, &longer.0), Err(Rule::Capacity));
    // Nothing of it is kept: the announcement of the host is taken as before.
    let device = nodes[HOST].device();
    let slot = nodes[NEW].core.peer_slot(device.as_bytes()).unwrap();
    assert_eq!(nodes[NEW].core.peer_table[slot].peer.as_ref().unwrap().announcement_length, 0);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &whole.bytes), Ok(()));
}

#[test]
fn the_names_that_no_host_line_brought_are_asked_of_the_host_in_a_new_pipe() {
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, _) = host_new_and_member(&mut memories);
    nodes[OTHER].core.group.as_mut().unwrap().names = false;
    assert!(!nodes[OTHER].core.state_request_owed);
    nodes[HOST].core.start_session(START).unwrap();
    let mut asked = false;
    for _ in 0..MOST_ROUNDS {
        for node in &mut nodes {
            store_all(node);
        }
        asked |= nodes[OTHER].core.state_request_owed;
        let messages = collect(&mut nodes);
        for message in messages {
            deliver_all(&mut nodes, core::slice::from_ref(&message));
            asked |= nodes[OTHER].core.state_request_owed;
        }
    }
    assert!(asked);
}

#[test]
fn a_refused_admission_request_leaves_nothing_in_its_place_and_no_session_begins() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let mut record = disks[HOST].bytes_mut(RecordKind::AdmissionRequest).clone();
    record.push(0);
    let mut core = again.core(bootstrap_config());
    let length = u64::try_from(record.len()).unwrap();
    assert!(core.load_record(RecordKind::AdmissionRequest.value(), FIRST_REQUEST, length, 0, &record).is_err());
    assert!(core.areas.admission_requests.iter().all(|byte| *byte == 0));
    assert!(core.loading_request(FIRST_REQUEST).is_some(), "the place is free");
    assert_eq!(core.start_session(START), Err(Status::WrongState));
}

#[test]
fn a_device_key_of_another_length_begins_no_exchange() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    let session_key = nodes[NEW].core.areas.session_public[..first_suite().lengths().session_key].to_vec();
    let (device, public, address) = (nodes[NEW].device(), nodes[NEW].public.clone(), nodes[NEW].address);
    let mut begins_with = |device_key: &[u8]| {
        let session = KeyReference::NONE;
        let (boot_count, code_number) = (Number::FIRST, KeyReference::NONE);
        let other =
            OtherSide { device, device_key, session, session_key: &session_key, boot_count, code_number, address };
        nodes[HOST].core.begin_exchange(FIRST_EXCHANGE, &other).map_err(|failure| failure.status)
    };
    assert_eq!(begins_with(&public[1..]), Err(Status::Internal));
    assert_eq!(begins_with(&public), Ok(true));
}
