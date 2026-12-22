// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group of four cores driven through the exported functions alone, as a C program drives them:
//! the records of `crates/cpb-ffi/testdata/group-of-four.bin` given back, the messages of each
//! core carried to the others, and then the functions of sessions, peers, transfers and the host,
//! each with an answer that fills its structures.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library", feature = "host"))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::{CStr, c_void};
use core::ptr::null_mut;

use cpb::codec::{CipherSuite, MessageKind};
use cpb::device::events::{
    EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_READY, EVENT_KIND_SUSPENSION_CHANGED, EVENT_KIND_TRANSFER_OPENED,
};
use cpb::device::names::KeyLocation;
use cpb::device::session::{PURPOSE_SESSION_ANNOUNCEMENT, SIGNING_KEY_DEVICE};
use cpb::device::transmit::{DESTINATION_ALL_DEVICES, DESTINATION_DEVICE, DESTINATION_REPLY};
use cpb::status::Status;

use crate::core_api::*;
use crate::host_api::{cpb_core_cancel_suspension, cpb_core_certify_group_state, cpb_core_suspend_member};
use crate::peer_api::{PeerStateFields, cpb_core_get_peer, cpb_core_get_peer_address, cpb_core_receive};
use crate::session_api::{
    SignatureRequestFields, Transmit, cpb_core_cancel_signature_request, cpb_core_poll_signature_request,
    cpb_core_poll_transmit,
};
use crate::transfer_api::{
    cpb_core_cancel_transfer, cpb_core_forget_packets, cpb_core_forget_transfers, cpb_core_open_transfer,
    cpb_core_send_data, cpb_core_set_receive_limit,
};

/// The records of the group, as `cpb` writes them (`crates/cpb/src/device/unit_interface_group.rs`).
const GROUP_FILE: &[u8] = include_bytes!("../testdata/group-of-four.bin");
/// The suite of the group.
pub(crate) const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;
/// The devices, by their line.
pub(crate) const HOST: usize = 0;
const FIRST_MEMBER: usize = 1;
const SECOND_MEMBER: usize = 2;
const EXTERNAL_MEMBER: usize = 3;
const DEVICES: usize = 4;
/// The place of a device outside the group.
const OUTSIDE: usize = 4;
/// What an entry of the file is.
const ENTRY_RECORD: u8 = 1;
const ENTRY_EXTERNAL_KEY: u8 = 2;
/// The fields of an entry before its bytes: device, what, kind, index, length.
const ENTRY_DEVICE: usize = 0;
const ENTRY_WHAT: usize = 1;
const ENTRY_KIND: core::ops::Range<usize> = 2..4;
const ENTRY_INDEX: core::ops::Range<usize> = 4..8;
const ENTRY_LENGTH: core::ops::Range<usize> = 8..12;
const ENTRY_HEADER: usize = ENTRY_LENGTH.end;
/// Random bytes the application gives: the least a core takes for its first seed.
pub(crate) const ENTROPY_LENGTH: usize = 48;
/// The random bytes of each device, and of the one outside: another byte for each.
const ENTROPY_BYTES: [u8; OUTSIDE + 1] = [0x11, 0x22, 0x33, 0x44, 0x55];
/// The devices of the group, as a limit.
const GROUP_SIZE: u32 = 4;
/// Transfers, queued packets and the receive window of each core.
const TRANSFERS: u32 = 2;
const WINDOW: u32 = 4;
/// The longest part of a message or record each core lends, and its queued outputs and log records.
const MESSAGE_PART: u32 = 64;
const QUEUED_OUTPUTS: u32 = 8;
/// Transport addresses each core keeps of a peer.
const ADDRESSES_PER_PEER: u32 = 2;
/// The limits of the cores: room for the whole group, its transfers and its records in parts.
pub(crate) const GROUP_LIMITS: CoreLimits = CoreLimits {
    max_peers: GROUP_SIZE,
    max_open_transfers: TRANSFERS,
    max_queued_packets: TRANSFERS,
    receive_window: WINDOW,
    max_hosted_members: GROUP_SIZE,
    kept_owner_key_updates: 0,
    max_hosted_epochs: 0,
    max_admission_requests: 0,
    max_bootstrapping_codes: 0,
    max_copied_keys: 0,
    max_message_part: MESSAGE_PART,
    max_queued_outputs: QUEUED_OUTPUTS,
    max_log_records: QUEUED_OUTPUTS,
    max_addresses_per_peer: ADDRESSES_PER_PEER,
};
/// The transport address of each device is one byte, its line.
const ADDRESS_LENGTH: u8 = 1;
/// The boot count of the first session of a device.
const FIRST_BOOT_COUNT: u32 = 1;
/// Each peer has sent from one address.
const ADDRESSES_SEEN: u32 = 1;
/// The code of the storage under a store that succeeded.
const NO_UNDERLYING_CODE: i32 = 0;
/// The time of the sessions, in milliseconds, and the time of each later call.
pub(crate) const START_TIME: u64 = 1_000;
pub(crate) const LATER_TIME: u64 = 2_000;
/// The most rounds of carrying messages before the group is taken as settled.
const MOST_ROUNDS: usize = 16;
/// The application protocol and the length of the transfer of the test.
const PROTOCOL: u16 = 9;
const TRANSFER_LENGTH: u32 = 128;
/// The payload of its one data packet.
const PAYLOAD: &[u8] = b"payload of a transfer";
/// The first packet number of a transfer.
const FIRST_PACKET: u32 = 1;
/// The receive limit the second member sets, in packets.
const RECEIVE_LIMIT: u32 = 3;

/// One entry of the file.
struct Entry {
    device: usize,
    what: u8,
    kind: u32,
    index: u32,
    bytes: &'static [u8],
}

/// The entries of the file.
fn entries() -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut rest = GROUP_FILE;
    while !rest.is_empty() {
        let (header, after) = rest.split_at(ENTRY_HEADER);
        let number = |range: core::ops::Range<usize>| {
            header[range].iter().fold(0_u32, |value, byte| value.checked_shl(u8::BITS).unwrap() | u32::from(*byte))
        };
        let length = usize::try_from(number(ENTRY_LENGTH)).unwrap();
        let (bytes, after) = after.split_at(length);
        entries.push(Entry {
            device: usize::from(header[ENTRY_DEVICE]),
            what: header[ENTRY_WHAT],
            kind: number(ENTRY_KIND),
            index: number(ENTRY_INDEX),
            bytes,
        });
        rest = after;
    }
    entries
}

/// A block of memory with the alignment the header asks for.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Block([u8; MEMORY_ALIGNMENT]);

/// One device of the group: its memory, its core, its transport address and its key reference.
pub(crate) struct Device {
    _memory: Vec<Block>,
    pub(crate) core: *mut CoreHandle,
    pub(crate) address: TransportAddressFields,
    pub(crate) reference: KeyReferenceFields,
}

pub(crate) fn status(value: u32) -> Status {
    Status::from_value(value).unwrap()
}

/// The configuration of a device of the group with its key at `location`.
fn config(suites: &[u32], location: KeyLocation, limits: CoreLimits) -> CoreConfig {
    CoreConfig {
        struct_size: u32::try_from(size_of::<CoreConfig>()).unwrap(),
        cipher_suites: suites.as_ptr(),
        cipher_suite_count: u32::try_from(suites.len()).unwrap(),
        limits,
        device_key_location: location.value(),
        default_receive_limit: 0,
    }
}

/// Polls and confirms every record `core` has waiting.
pub(crate) fn store_all(core: *mut CoreHandle) {
    loop {
        // SAFETY: `Store` is plain data; the size is set as the caller sets it.
        let mut store: Store = unsafe { core::mem::zeroed() };
        store.struct_size = u32::try_from(size_of::<Store>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_store(core, &raw mut store) });
        if polled == Status::Empty {
            return;
        }
        assert_eq!(polled, Status::Ok);
        let end = store.offset.checked_add(u64::try_from(store.part.length).unwrap()).unwrap();
        if end == store.record_length {
            // SAFETY: the core is live.
            let confirmed =
                unsafe { cpb_core_confirm_store(core, store.store_id, Status::Ok.value(), NO_UNDERLYING_CODE) };
            assert_eq!(status(confirmed), Status::Ok);
        }
    }
}

/// The four devices of the group, each with its records given back and its session started.
fn group() -> Vec<Device> {
    (0..DEVICES).map(|device| device_of_group(device, GROUP_LIMITS)).collect()
}

/// The device of line `device` of the group, with `limits`, with its records given back and its session
/// started.
pub(crate) fn device_of_group(device: usize, limits: CoreLimits) -> Device {
    let location = if device == EXTERNAL_MEMBER { KeyLocation::External } else { KeyLocation::InLibrary };
    let made = fresh_device(device, location, limits);
    let core = made.core;
    for entry in entries().iter().filter(|entry| entry.device == device) {
        // SAFETY: the core is live and the bytes are the file's.
        let given = unsafe {
            if entry.what == ENTRY_EXTERNAL_KEY {
                store_all(core);
                cpb_core_set_external_device_key(
                    core,
                    u32::from(SUITE.value()),
                    entry.bytes.as_ptr(),
                    entry.bytes.len(),
                )
            } else {
                assert_eq!(entry.what, ENTRY_RECORD);
                let length = u64::try_from(entry.bytes.len()).unwrap();
                cpb_core_load_record(core, entry.kind, entry.index, length, 0, entry.bytes.as_ptr(), entry.bytes.len())
            }
        };
        assert_eq!(status(given), Status::Ok, "entry of kind {} of device {device}", entry.kind);
    }
    store_all(core);
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_start_session(core, START_TIME) }), Status::Ok);
    store_all(core);
    Device { reference: state_of(core).device, ..made }
}

/// A new core with `limits` and random bytes of its own, at the transport address of `device`, without a
/// device key.
fn fresh_device(device: usize, location: KeyLocation, limits: CoreLimits) -> Device {
    let suites = [u32::from(SUITE.value())];
    let config = config(&suites, location, limits);
    let mut size = 0;
    // SAFETY: both pointers are to values of the test.
    assert_eq!(status(unsafe { cpb_core_memory_size(&raw const config, &raw mut size) }), Status::Ok);
    let mut memory = vec![Block([0; MEMORY_ALIGNMENT]); size.div_ceil(MEMORY_ALIGNMENT)];
    let mut core = null_mut();
    // SAFETY: the memory is aligned, has `size` bytes and lives as long as the device.
    let made = unsafe { cpb_core_init(&raw mut core, memory.as_mut_ptr().cast::<c_void>(), size, &raw const config) };
    assert_eq!(status(made), Status::Ok);
    let entropy = [ENTROPY_BYTES[device]; ENTROPY_LENGTH];
    // SAFETY: the core is live and the bytes are the test's.
    assert_eq!(status(unsafe { cpb_core_add_entropy(core, entropy.as_ptr(), entropy.len()) }), Status::Ok);
    let mut address = TransportAddressFields { length: ADDRESS_LENGTH, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
    address.bytes[..usize::from(ADDRESS_LENGTH)].fill(u8::try_from(device).unwrap());
    Device { _memory: memory, core, address, reference: state_of(core).device }
}

/// A device outside any group, with `limits` and a device key made in the library.
pub(crate) fn device_outside(limits: CoreLimits) -> Device {
    let made = fresh_device(OUTSIDE, KeyLocation::InLibrary, limits);
    let suite = u32::from(SUITE.value());
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_generate_device_key(made.core, suite) }), Status::SeedNotStored);
    store_all(made.core);
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_generate_device_key(made.core, suite) }), Status::Ok);
    store_all(made.core);
    Device { reference: state_of(made.core).device, ..made }
}

/// The state of `core`.
pub(crate) fn state_of(core: *mut CoreHandle) -> CoreStateFields {
    // SAFETY: plain data, filled by the call.
    let mut state: CoreStateFields = unsafe { core::mem::zeroed() };
    state.struct_size = u32::try_from(size_of::<CoreStateFields>()).unwrap();
    // SAFETY: the core is live and the structure is the test's.
    assert_eq!(status(unsafe { cpb_core_get_state(core, &raw mut state) }), Status::Ok);
    state
}

/// Whether two key references name the same device.
pub(crate) fn same_device(first: &KeyReferenceFields, second: &KeyReferenceFields) -> bool {
    first.length == second.length
        && first.bytes[..usize::from(first.length)] == second.bytes[..usize::from(first.length)]
}

/// Carries the messages of every device to the devices they are for until none sends more, and
/// confirms the records each writes; the number of parts carried.
pub(crate) fn settle(devices: &[Device], now: u64) -> usize {
    let mut carried = 0_usize;
    for _ in 0..MOST_ROUNDS {
        let mut moved = false;
        for (from, sender) in devices.iter().enumerate() {
            loop {
                // SAFETY: plain data, filled by the call.
                let mut transmit: Transmit = unsafe { core::mem::zeroed() };
                transmit.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
                // SAFETY: the core is live and the structure is the test's.
                let polled = status(unsafe { cpb_core_poll_transmit(sender.core, &raw mut transmit) });
                if polled == Status::Empty {
                    break;
                }
                assert_eq!(polled, Status::Ok);
                moved = true;
                carried = carried.checked_add(1).unwrap();
                let destination = transmit.destination;
                for (_, receiver) in devices.iter().enumerate().filter(|(to, _)| *to != from) {
                    let reaches = match destination.kind {
                        DESTINATION_ALL_DEVICES => true,
                        DESTINATION_DEVICE => same_device(&destination.device, &receiver.reference),
                        DESTINATION_REPLY => {
                            destination.transport_address.length == receiver.address.length
                                && destination.transport_address.bytes == receiver.address.bytes
                        }
                        other => panic!("destination kind {other}"),
                    };
                    if reaches {
                        // SAFETY: the core is live; the part is lent until the next call of the sender.
                        let _ = unsafe {
                            cpb_core_receive(
                                receiver.core,
                                now,
                                &raw const sender.address,
                                transmit.message_length,
                                transmit.offset,
                                transmit.part.bytes,
                                transmit.part.length,
                            )
                        };
                    }
                }
            }
        }
        for device in devices {
            store_all(device.core);
        }
        if !moved {
            return carried;
        }
    }
    panic!("the group does not settle");
}

/// The events `core` has waiting, polled, each with a copy of the payload it lends: the bytes stay
/// valid only until the next call into the core.
fn event_kinds(core: *mut CoreHandle) -> Vec<(u32, EventFields, Vec<u8>)> {
    let mut events = Vec::new();
    loop {
        // SAFETY: plain data, filled by the call.
        let mut event: EventFields = unsafe { core::mem::zeroed() };
        event.struct_size = u32::try_from(size_of::<EventFields>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_event(core, &raw mut event) });
        if polled == Status::Empty {
            return events;
        }
        assert_eq!(polled, Status::Ok);
        let payload = if event.kind == EVENT_KIND_PACKET_ACCEPTED {
            // SAFETY: the kind names the member of the union the core wrote; its payload is lent
            // until the next call on the core.
            unsafe {
                let payload = event.detail.packet_accepted.payload;
                core::slice::from_raw_parts(payload.bytes, payload.length).to_vec()
            }
        } else {
            Vec::new()
        };
        events.push((event.kind, event, payload));
    }
}

/// The device whose key is held outside asks for the signature of its announcement; the test
/// cancels it.
fn cancel_the_signature_request(devices: &[Device]) {
    // SAFETY: plain data, filled by the call.
    let mut request: SignatureRequestFields = unsafe { core::mem::zeroed() };
    request.struct_size = u32::try_from(size_of::<SignatureRequestFields>()).unwrap();
    let external = devices[EXTERNAL_MEMBER].core;
    // SAFETY: the core is live and the structure is the test's.
    assert_eq!(status(unsafe { cpb_core_poll_signature_request(external, &raw mut request) }), Status::Ok);
    assert_eq!((request.cipher_suite, request.signing_key), (u32::from(SUITE.value()), SIGNING_KEY_DEVICE));
    assert_eq!(request.message_kind, u32::from(MessageKind::SessionAnnouncement.value()));
    // SAFETY: the purpose is static text of the library.
    assert_eq!(unsafe { CStr::from_ptr(request.purpose) }, PURPOSE_SESSION_ANNOUNCEMENT);
    let public = entries().into_iter().find(|entry| entry.what == ENTRY_EXTERNAL_KEY).unwrap().bytes;
    // SAFETY: the key is lent until the next call on the core.
    assert_eq!(unsafe { core::slice::from_raw_parts(request.public_key.bytes, request.public_key.length) }, public);
    assert!(request.signed_content.length > 0 && !request.signed_content.bytes.is_null());
    // SAFETY: the core is live.
    let cancelled = unsafe { cpb_core_cancel_signature_request(external, request.request_id) };
    assert_eq!(status(cancelled), Status::Ok);
}

/// The first member holds the sessions of the host and the second member.
fn check_the_peers_of_the_first_member(devices: &[Device]) {
    let first = devices[FIRST_MEMBER].core;
    let state = state_of(first);
    assert!(state.ready);
    let mut named = Vec::new();
    for slot in 0..state.peer_count {
        // SAFETY: plain data, filled by the call.
        let mut peer: PeerStateFields = unsafe { core::mem::zeroed() };
        peer.struct_size = u32::try_from(size_of::<PeerStateFields>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        assert_eq!(status(unsafe { cpb_core_get_peer(first, slot, &raw mut peer) }), Status::Ok);
        let device = devices.iter().position(|device| same_device(&device.reference, &peer.device)).unwrap();
        assert_eq!(peer.is_host, device == HOST);
        // Every line of the group may send to every other, and the host to each.
        assert_eq!((peer.may_send_to, peer.may_receive_from), (true, true));
        assert_eq!(
            (peer.boot_count, peer.address_count, peer.last_received),
            (FIRST_BOOT_COUNT, ADDRESSES_SEEN, START_TIME)
        );
        assert!(!peer.display_name.bytes.is_null() && peer.display_name.length > 0);
        let mut address = TransportAddressFields { length: 0, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
        let mut last_received = 0;
        // SAFETY: the core is live and every pointer is to a value of the test.
        let given = unsafe {
            cpb_core_get_peer_address(first, &raw const peer.device, 0, &raw mut address, &raw mut last_received)
        };
        assert_eq!(status(given), Status::Ok);
        assert_eq!(
            (address.length, address.bytes, last_received),
            (ADDRESS_LENGTH, devices[device].address.bytes, START_TIME)
        );
        named.push(device);
    }
    named.sort_unstable();
    assert_eq!(named, [HOST, SECOND_MEMBER]);
}

/// A transfer of the first member to the second, with one data packet.
fn send_a_transfer_to_the_second_member(devices: &[Device]) {
    let first = devices[FIRST_MEMBER].core;
    let second = devices[SECOND_MEMBER].core;
    let to_second = devices[SECOND_MEMBER].reference;
    let from_first = devices[FIRST_MEMBER].reference;
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_set_receive_limit(second, PROTOCOL, RECEIVE_LIMIT) }), Status::Ok);
    let mut number = 0;
    // SAFETY: the core is live and every pointer is to a value of the test.
    let opened = unsafe {
        cpb_core_open_transfer(first, LATER_TIME, &raw const to_second, TRANSFER_LENGTH, PROTOCOL, &raw mut number)
    };
    assert_eq!(status(opened), Status::Ok);
    assert!(number > 0);
    // SAFETY: the core is live and every pointer is to a value of the test.
    let sent = unsafe {
        cpb_core_send_data(
            first,
            LATER_TIME,
            &raw const to_second,
            number,
            FIRST_PACKET,
            true,
            PAYLOAD.as_ptr(),
            PAYLOAD.len(),
        )
    };
    assert_eq!(status(sent), Status::Ok);
    settle(devices, LATER_TIME);
    let events = event_kinds(second);
    let (_, opened, _) = events.iter().find(|(kind, _, _)| *kind == EVENT_KIND_TRANSFER_OPENED).unwrap();
    // SAFETY: the kind names the member of the union the core wrote.
    let opened = unsafe { opened.detail.transfer_opened };
    assert!(same_device(&opened.transfer.peer, &from_first));
    assert_eq!((opened.transfer.transfer_number, opened.application_protocol), (number, PROTOCOL));
    assert_eq!((opened.max_transfer_length, opened.receive_limit), (TRANSFER_LENGTH, RECEIVE_LIMIT));
    let (_, accepted, payload) = events.iter().find(|(kind, _, _)| *kind == EVENT_KIND_PACKET_ACCEPTED).unwrap();
    // SAFETY: the kind names the member of the union the core wrote.
    let accepted = unsafe { accepted.detail.packet_accepted };
    assert_eq!(
        (accepted.transfer.transfer_number, accepted.packet_number, accepted.end_of_transfer),
        (number, FIRST_PACKET, true)
    );
    assert_eq!(payload, PAYLOAD);
    // The receiver forgets the packets and the transfers of the first member up to that number.
    // SAFETY: the core is live and the pointer is to a value of the test.
    let forgotten = unsafe { cpb_core_forget_packets(second, &raw const from_first, number, FIRST_PACKET) };
    assert_eq!(status(forgotten), Status::Ok);
    // SAFETY: as above.
    assert_eq!(status(unsafe { cpb_core_forget_transfers(second, &raw const from_first, number) }), Status::Ok);
    // SAFETY: as above.
    let forgotten = unsafe { cpb_core_forget_packets(second, &raw const from_first, number, FIRST_PACKET) };
    assert_eq!(status(forgotten), Status::UnknownTransfer, "a transfer forgotten is gone");
    // The sender holds no transfer it sent whole; it cancels the next one it opens, once.
    let cancel = |number: u32| {
        // SAFETY: the core is live and the pointer is to a value of the test.
        let cancelled = unsafe { cpb_core_cancel_transfer(first, LATER_TIME, &raw const to_second, number) };
        status(cancelled)
    };
    assert_eq!(cancel(number), Status::UnknownTransfer);
    let mut next = 0;
    // SAFETY: the core is live and every pointer is to a value of the test.
    let opened = unsafe {
        cpb_core_open_transfer(first, LATER_TIME, &raw const to_second, TRANSFER_LENGTH, PROTOCOL, &raw mut next)
    };
    assert_eq!((status(opened), next), (Status::Ok, number.checked_add(1).unwrap()));
    assert_eq!(cancel(next), Status::Ok);
    assert_eq!(cancel(next), Status::UnknownTransfer);
}

/// The host suspends the first member, lifts the suspension and certifies again.
fn suspend_and_lift_the_first_member(devices: &[Device]) {
    let first = devices[FIRST_MEMBER].core;
    let from_first = devices[FIRST_MEMBER].reference;
    let host = devices[HOST].core;
    // SAFETY: the core is live and the pointer is to a value of the test.
    assert_eq!(status(unsafe { cpb_core_suspend_member(host, LATER_TIME, &raw const from_first) }), Status::Ok);
    store_all(host);
    settle(devices, LATER_TIME);
    let kinds: Vec<u32> = event_kinds(first).into_iter().map(|(kind, _, _)| kind).collect();
    assert!(kinds.contains(&EVENT_KIND_SUSPENSION_CHANGED), "{kinds:?}");
    assert!(state_of(first).suspended);
    // SAFETY: as above.
    assert_eq!(status(unsafe { cpb_core_cancel_suspension(host, LATER_TIME, &raw const from_first) }), Status::Ok);
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_certify_group_state(host, LATER_TIME) }), Status::Ok);
    store_all(host);
    settle(devices, LATER_TIME);
    assert!(!state_of(first).suspended);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "four cores sign and check P-256 signatures, about an hour under Miri; the same group runs \
              under ASan and UBSan in crates/cpb-ffi/c/link_check.c"
)]
fn a_group_lives_through_the_exported_functions() {
    let devices = group();
    cancel_the_signature_request(&devices);
    assert!(settle(&devices, START_TIME) > 0);
    for member in [FIRST_MEMBER, SECOND_MEMBER] {
        let kinds: Vec<u32> = event_kinds(devices[member].core).into_iter().map(|(kind, _, _)| kind).collect();
        assert!(kinds.contains(&EVENT_KIND_READY), "member {member}: {kinds:?}");
    }
    check_the_peers_of_the_first_member(&devices);
    send_a_transfer_to_the_second_member(&devices);
    suspend_and_lift_the_first_member(&devices);
}
