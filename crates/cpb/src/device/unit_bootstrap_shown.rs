// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a new device does with the group a host shows it, until its records are written, and what is
//! left of that group when the bootstrapping does not succeed (format 8.4, 8.5, 9.9; `api.md` 5.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::bootstrap_device::FIRST_REPEAT_INTERVAL;
use super::bootstrap_exchange::{OWN_EXCHANGE, exchange_bytes_length};
use super::names::{LogLevel, RecordKind, Role, Rule};
use super::records::encode_removed;
use super::store::{StoreContent, StoreQueue};
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, Passed, collect, memories};
use super::unit_session_support::{START, poll_message};
use super::unit_state::host_line_message;
use super::unit_support::{Memory, entropy, first_suite, poll_record, store_next};
use crate::codec::{LineIndex, MessageKind, Number};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The group state of the host when it bootstraps the device, and one that names it.
const SHOWN: Number = Number::of(2);
const NAMING: Number = Number::of(3);
/// The line of the device in it.
const NEW_LINE: LineIndex = LineIndex::of(1);
/// A byte of the entropy of a device whose key is not written yet.
const ENTROPY_BYTE: u8 = 0x33;
/// A byte no public key or encapsulation of a curve consists of.
const NO_KEY_BYTE: u8 = 0xFF;
/// The records of the group a new device is shown, in the order in which it writes them.
const RECORDS_SHOWN: [RecordKind; 4] =
    [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group];
/// Messages sent again before the next step comes.
const REPEATS: usize = 3;

/// Whether every byte of `area` is erased.
fn is_erased(area: &[u8]) -> bool {
    area.iter().all(|byte| *byte == 0)
}

/// Whether `core` holds no Group beside its own.
fn holds_no_next_group(core: &Core<'_>) -> bool {
    core.group_records.next_group.is_none() && is_erased(core.areas.next_group)
}

/// Whether `core` holds nothing of a group state beside its own.
fn holds_no_next_state(core: &Core<'_>) -> bool {
    core.group_records.next_group_state.is_none()
        && core.group_records.next_host_line.is_none()
        && is_erased(core.areas.next_group_state)
        && is_erased(core.areas.next_host_line)
}

/// Whether `core` holds nothing of a group it was shown and does not hold.
fn holds_no_group_shown(core: &Core<'_>) -> bool {
    holds_no_next_group(core) && holds_no_next_state(core)
}

/// Two bootstrap packets of the host of `nodes`, the second for an answer of the device sent again.
fn two_packets(nodes: &mut [Node<'_>]) -> [Passed; 2] {
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let first = message_of_bootstrapping(nodes, HOST, MessageKind::Packet);
    let answer = repeated(nodes);
    assert_eq!(deliver_all(nodes, &answer), [(HOST, Rule::Once)]);
    let second = collect(&mut nodes[..=HOST]).swap_remove(0);
    assert_eq!(kind_of(&second.bytes), MessageKind::Packet);
    [first, second]
}

#[test]
fn a_bootstrap_packet_that_comes_again_is_acknowledged_again() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let [first, second] = two_packets(&mut nodes);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &first.bytes), Ok(()));
    // Not while the records of the first are written.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &second.bytes), Err(Rule::Once));
    let of_new = |nodes: &mut [Node<'_>]| {
        store_all(&mut nodes[NEW]);
        let sent = collect(&mut nodes[..=NEW]);
        sent.into_iter().filter(|message| kind_of(&message.bytes) == MessageKind::Packet).collect::<Vec<_>>()
    };
    assert_eq!(of_new(&mut nodes).len(), 1);
    // Nothing of it is taken, and the acknowledgement goes once more.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &second.bytes), Err(Rule::Once));
    let again = of_new(&mut nodes);
    assert_eq!(again.len(), 1);
    // The same bytes bring no further one.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &second.bytes), Err(Rule::Once));
    assert_eq!(of_new(&mut nodes).len(), 0);
    let host = nodes[HOST].device();
    let of_host = |entry: &&super::peers::PeerSlot| entry.peer.as_ref().is_some_and(|peer| peer.device == host);
    assert_eq!(nodes[NEW].core.peer_table.iter().filter(of_host).count(), 1);
    // The first acknowledgement was lost.
    assert_eq!(deliver_all(&mut nodes, &again), []);
    assert_eq!(settle_all(&mut nodes).1, []);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

#[test]
fn a_bootstrapping_that_ends_leaves_nothing_of_the_group() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    // After the answer to the host, and with what it showed.
    for (from, kind) in [(NEW, MessageKind::BootstrapDeviceAnnouncement), (HOST, MessageKind::Packet)] {
        start(&mut nodes[NEW], &code);
        let message = message_of_bootstrapping(&mut nodes, from, kind);
        if from == HOST {
            assert_eq!(deliver(&mut nodes, NEW, HOST, &message.bytes), Ok(()));
        }
        assert!(!holds_no_group_shown(&nodes[NEW].core));
        nodes[NEW].core.start_session(START).unwrap();
        assert!(holds_no_group_shown(&nodes[NEW].core), "{kind:?}");
    }
}

#[test]
fn a_device_bootstrapped_holds_no_group_beside_its_own() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    settle_all(&mut nodes);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    assert!(holds_no_group_shown(&nodes[NEW].core));
    // Nor its code, once the host shows that it has the acknowledgement.
    assert!(nodes[NEW].core.bootstrapping.is_none());
    assert!(is_erased(nodes[NEW].core.areas.own_code));
}

#[test]
fn a_group_state_names_the_device_before_the_host_shows_that_it_heard_it() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    store_all(&mut nodes[NEW]);
    assert!(nodes[NEW].core.bootstrapping.is_some());
    let message = host_line_message(&naming_new_device(&nodes, NAMING), NEW_LINE);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &message), Ok(()));
    store_all(&mut nodes[NEW]);
    let state = nodes[NEW].core.state();
    assert_eq!((state.role, state.group_state_number), (Role::Member, Some(NAMING)));
}

#[test]
fn a_new_session_keeps_the_group_state_that_names_the_device() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let message = host_line_message(&naming_new_device(&nodes, NAMING), NEW_LINE);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &message), Ok(()));
    nodes[NEW].core.start_session(START).unwrap();
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    assert_eq!(nodes[NEW].core.state().role, Role::Member);
    assert_eq!(nodes[NEW].core.state().group_state_number, Some(NAMING));
}

#[test]
fn a_record_that_could_not_be_written_leaves_the_exchange_alone() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let [first, second] = two_packets(&mut nodes);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &first.bytes), Ok(()));
    let polled = poll_record(&mut nodes[NEW].core).unwrap();
    assert_eq!(polled.kind, RecordKind::ShownGroupState);
    let now = nodes[NEW].core.time;
    nodes[NEW].core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
    let new = &nodes[NEW].core;
    assert!(new.group_records.next_group.is_some());
    // The intervals began again with the packet.
    assert_eq!(new.own_repeat_time(), now.checked_add(FIRST_REPEAT_INTERVAL));
    // The packet of the host that comes again is taken in place of the one whose records failed.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &second.bytes), Ok(()));
    store_all(&mut nodes[NEW]);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

#[test]
fn each_step_begins_the_intervals_again() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    let mut announcement = Vec::new();
    for _ in 0..REPEATS {
        announcement = repeated(&mut nodes);
    }
    assert_eq!(deliver_all(&mut nodes, &announcement), []);
    let answer = sent(&mut nodes);
    assert_eq!(deliver_all(&mut nodes, &answer), []);
    let answer = sent(&mut nodes);
    assert_eq!(kind_of(&answer[0].bytes), MessageKind::BootstrapDeviceAnnouncement);
    let new = &nodes[NEW].core;
    assert_eq!(new.own_repeat_time(), new.time.checked_add(FIRST_REPEAT_INTERVAL));
}

#[test]
fn the_records_of_a_bootstrapping_given_up_do_not_count_for_the_next() {
    // Of the records of the group shown, the first ones are written and the next is not confirmed yet.
    for (written, waiting) in RECORDS_SHOWN.into_iter().enumerate() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new(&mut memories);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
        let new = &mut nodes[NEW].core;
        assert!((0..written).all(|position| store_next(new).kind == RECORDS_SHOWN[position]));
        let left = poll_record(new).unwrap();
        assert_eq!(left.kind, waiting);
        start(&mut nodes[NEW], &code);
        store_all(&mut nodes[NEW]);
        // The messages up to the packet, without a further record of the new device.
        for (from, to) in [(NEW, HOST), (HOST, NEW), (NEW, HOST)] {
            let message = poll_message(&mut nodes[from].core).unwrap();
            assert_eq!(deliver(&mut nodes, to, from, &message.bytes), Ok(()));
        }
        let packet = poll_message(&mut nodes[HOST].core).unwrap();
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Err(Rule::Capacity));
        nodes[NEW].core.confirm_store(left.store_id, Status::Ok.value(), 0).unwrap();
        store_all(&mut nodes[NEW]);
        let again = repeated(&mut nodes);
        deliver_all(&mut nodes, &again);
        settle_all(&mut nodes);
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "{waiting:?}");
        assert!(nodes[HOST].core.admission_request(0).is_ok());
    }
}

#[test]
fn the_records_of_the_group_shown_wait_for_a_place() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    let new = &mut nodes[NEW].core;
    while new.poll_log().unwrap().is_some() {}
    while StoreQueue::has_room(new.store_table, 1) {
        new.queue_record(StoreContent::DeviceKey).unwrap();
    }
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
    settle_all(&mut nodes);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    while let Some(record) = nodes[NEW].core.poll_log().unwrap() {
        assert_ne!(record.level, LogLevel::Error, "{record:?}");
    }
}

#[test]
fn a_device_without_a_stored_key_or_one_that_was_removed_is_not_bootstrapped() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut others = [0, 1].map(|_| Memory::new(&bootstrap_config(), 0));
    let (mut nodes, disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    let [unwritten, removed] = &mut others;
    let mut new = unwritten.core(bootstrap_config());
    new.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    let suite = u32::from(first_suite().value());
    assert_eq!(new.generate_device_key(suite), Err(Status::SeedNotStored));
    store_next(&mut new);
    new.generate_device_key(suite).unwrap();
    assert_eq!(new.start_bootstrapping(START, &code, PROPOSED_NAME), Err(Status::WrongState));
    store_next(&mut new);
    assert_eq!(new.start_bootstrapping(START, &code, PROPOSED_NAME), Ok(()));
    // The group owner removed the device: it returns only with a new device key.
    let mut disk = disks[NEW].clone();
    let mut record = vec![0; size_of::<u64>()];
    let length = encode_removed(SHOWN, &mut record).unwrap();
    record.truncate(length);
    disk.put(vec![(RecordKind::Removed, record)], &bootstrap_config());
    let mut node = disk.restart(removed, &nodes[NEW]);
    assert_eq!(node.core.start_bootstrapping(START, &code, PROPOSED_NAME), Err(Status::WrongState));
    let mut own = vec![0; node.core.device_code_length().unwrap()];
    assert_eq!(node.core.issue_device_bootstrapping_code(&mut own), Err(Status::WrongState));
}

/// Has the host of `nodes`, which signs with `private`, answer the new device with what `change` makes of
/// its session public key and its encapsulation; what the device says to it.
fn answered_with(
    nodes: &mut [Node<'_>],
    private: &[u8],
    change: impl FnOnce(&mut [u8], &mut [u8]),
) -> Result<(), Rule> {
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(nodes, HOST, NEW, &announcement.bytes), Ok(()));
    let new = nodes[NEW].device();
    let host = &mut nodes[HOST].core;
    let slot = host.exchange_slots().find(|slot| host.exchange(*slot).is_some_and(|exchange| exchange.device == new));
    let lengths = first_suite().lengths();
    let session_key = host.areas.session_public.get_mut(..lengths.session_key).unwrap();
    let kept = session_key.to_vec();
    let mut exchanges = host.areas.exchange_bytes.chunks_mut(exchange_bytes_length(first_suite()));
    let before =
        [lengths.device_key, lengths.session_key, lengths.shared_secret, lengths.shared_secret].iter().sum::<usize>();
    let encapsulation = exchanges.nth(slot.unwrap()).unwrap().get_mut(before..).unwrap();
    change(session_key, encapsulation.get_mut(..lengths.encapsulation).unwrap());
    // The host signs what it was made to say.
    assert_eq!(sign_requests(&mut nodes[HOST], private), [MessageKind::BootstrapHostAnnouncement]);
    let answer = collect(&mut nodes[..=HOST]).swap_remove(0);
    nodes[HOST].core.areas.session_public[..kept.len()].copy_from_slice(&kept);
    let answered = deliver(nodes, NEW, HOST, &answer.bytes);
    nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
    answered
}

#[test]
fn a_host_that_signs_a_key_or_an_encapsulation_that_is_none_is_not_answered() {
    let suite = first_suite();
    let (crypto, lengths) = (suite_crypto(suite).unwrap(), suite.lengths());
    let mut shared = vec![0; lengths.shared_secret];
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut host_memory = Memory::new(&external_bootstrap_config(), 0);
    let mut nodes = bootstrap_nodes(&mut memories);
    let private = host_with_external_key(&mut nodes, &mut host_memory);
    let mut made = vec![0; lengths.encapsulation];
    let randomness = vec![ENTROPY_BYTE; crypto.private_lengths().kem_encapsulation_randomness];
    let no_key = vec![NO_KEY_BYTE; lengths.session_key];
    if crypto.kem_encap(&no_key, &randomness, &mut shared, &mut made).is_err() {
        let answered = answered_with(&mut nodes, &private, |session_key, _| session_key.fill(NO_KEY_BYTE));
        assert_eq!(answered, Err(Rule::Malformed));
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        assert!(holds_no_next_group(&nodes[NEW].core));
    }
    // Some mechanisms take every encapsulation of the right length and derive another secret.
    let own = &nodes[NEW].core.areas;
    let (private_key, public_key) = (&*own.session_private, &own.session_public[..lengths.session_key]);
    let private_key = &private_key[..crypto.private_lengths().kem_private_key];
    let no_encapsulation = vec![NO_KEY_BYTE; lengths.encapsulation];
    if crypto.kem_decap(&no_encapsulation, private_key, public_key, &mut shared).is_err() {
        let answered = answered_with(&mut nodes, &private, |_, encapsulation| encapsulation.fill(NO_KEY_BYTE));
        assert_eq!(answered, Err(Rule::Decapsulation));
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        assert!(holds_no_next_group(&nodes[NEW].core));
    }
}
