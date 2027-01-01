// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group of four cores driven through the exported functions alone, as a C program drives them:
//! the records of `crates/cpb-ffi/testdata/group-of-four.bin` given back, the messages of each
//! core carried to the others, and then the functions of sessions, peers, transfers and the host,
//! each with an answer that fills its structures.
//!
//! A build without the host part runs the same group without its host: the three group members are
//! given what the host sent in a build with that part (`crates/cpb-ffi/testdata/host-of-four.bin`),
//! which every device answers with the same bytes, because the random bytes of each are those of the
//! test. A build with the host part compares the file with what the host sends; with the environment
//! variable `CPB_WRITE_HOST_OF_FOUR` set it writes the file instead.
//!
//! That file is a list of entries, one for each part of a message of the host: the exchange of the test
//! it belongs to (1 byte), its round (1 byte), the lines of the devices it reaches as a set of bits
//! (1 byte), the length of the message, the offset of the part and the length of the part (4 bytes
//! each), then the part; numbers in network byte order.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library"))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::CStr;

use cpb::codec::MessageKind;
use cpb::device::events::{
    EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_READY, EVENT_KIND_SUSPENSION_CHANGED, EVENT_KIND_TRANSFER_OPENED,
};
use cpb::device::names::{KeyLocation, RecordKind};
use cpb::device::session::{PURPOSE_SESSION_ANNOUNCEMENT, SIGNING_KEY_DEVICE};
use cpb::status::Status;

use crate::core_api::*;
use crate::device_tests::*;
use crate::host_api::{cpb_core_cancel_suspension, cpb_core_certify_group_state, cpb_core_suspend_member};
use crate::overlap_tests::Shared;
use crate::peer_api::{PeerStateFields, cpb_core_get_peer, cpb_core_get_peer_address};
use crate::session_api::{SignatureRequestFields, cpb_core_cancel_signature_request, cpb_core_poll_signature_request};
use crate::transfer_api::{
    cpb_core_cancel_transfer, cpb_core_forget_packets, cpb_core_forget_transfers, cpb_core_open_transfer,
    cpb_core_send_data, cpb_core_set_receive_limit,
};

/// The records of the group, as `cpb` writes them (`crates/cpb/src/device/unit_interface_group.rs`).
const GROUP_FILE: &[u8] = include_bytes!("../testdata/group-of-four.bin");
/// What the host sends to the group members of the test.
const HOST_FILE: &[u8] = include_bytes!("../testdata/host-of-four.bin");
const HOST_FILE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/host-of-four.bin");
/// The environment variable that has the test write that file.
const WRITE_VARIABLE: &str = "CPB_WRITE_HOST_OF_FOUR";
/// The devices, by their line.
pub(crate) const HOST: usize = 0;
const FIRST_MEMBER: usize = 1;
const SECOND_MEMBER: usize = 2;
const EXTERNAL_MEMBER: usize = 3;
const DEVICES: usize = 4;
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
/// The fields of an entry of the file of the host before its bytes: exchange, round, receivers, length of
/// the message, offset, length.
const PART_EXCHANGE: usize = 0;
const PART_ROUND: usize = 1;
const PART_RECEIVERS: usize = 2;
const PART_MESSAGE: core::ops::Range<usize> = 3..7;
const PART_OFFSET: core::ops::Range<usize> = 7..11;
const PART_LENGTH: core::ops::Range<usize> = 11..15;
const PART_HEADER: usize = PART_LENGTH.end;
/// The boot count of the first session of a device.
const FIRST_BOOT_COUNT: u32 = 1;
/// Each peer has sent from one address.
const ADDRESSES_SEEN: u32 = 1;
/// The time of the sessions, in milliseconds, and the time of each later call.
pub(crate) const START_TIME: u64 = 1_000;
pub(crate) const LATER_TIME: u64 = 2_000;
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

/// The number in the bytes `range` of `header`.
fn number_of(header: &[u8], range: core::ops::Range<usize>) -> u32 {
    header[range].iter().fold(0_u32, |value, byte| value.checked_shl(u8::BITS).unwrap() | u32::from(*byte))
}

/// The entries of the file.
fn entries() -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut rest = GROUP_FILE;
    while !rest.is_empty() {
        let (header, after) = rest.split_at(ENTRY_HEADER);
        let number = |range| number_of(header, range);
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

/// The four devices of the group, each with its records given back and its session started. In a build
/// without the host part a core without any record is in the place of the host, and sends nothing.
fn group() -> Vec<Device> {
    let device = |line| match line {
        HOST if !cfg!(feature = "host") => fresh_device(SUITE, HOST, KeyLocation::InLibrary, GROUP_LIMITS),
        _ => device_of_group(line, GROUP_LIMITS),
    };
    (0..DEVICES).map(device).collect()
}

/// The group and what its host sends.
struct Group {
    devices: Vec<Device>,
    /// How often the messages of the devices were carried.
    exchanges: u8,
    /// The entries of the file of the host, as this run makes them.
    sent_by_host: Vec<u8>,
}

impl Group {
    /// Carries the messages of the devices until none sends more, with those of the host; how many parts.
    fn settle(&mut self, now: u64) -> usize {
        let from_file = if cfg!(feature = "host") { Vec::new() } else { parts_of_host(self.exchanges) };
        let carried = settle_with(&self.devices, &from_file, now);
        for part in carried.iter().filter(|part| part.sender == HOST) {
            self.keep(part);
        }
        self.exchanges = self.exchanges.checked_add(1).unwrap();
        carried.len()
    }

    /// Adds the entry of `part`, which the host sent, to those of the file.
    fn keep(&mut self, part: &CarriedPart) {
        let receivers = part.receivers.iter().fold(0_u8, |set, line| set | line_bit(*line));
        let length = |bytes: u64| u32::try_from(bytes).unwrap().to_be_bytes();
        self.sent_by_host.extend([self.exchanges, u8::try_from(part.round).unwrap(), receivers]);
        self.sent_by_host.extend(length(part.message_length));
        self.sent_by_host.extend(length(part.offset));
        self.sent_by_host.extend(length(u64::try_from(part.bytes.len()).unwrap()));
        self.sent_by_host.extend(&part.bytes);
    }
}

/// The bit of `line` in a set of lines.
fn line_bit(line: usize) -> u8 {
    1_u8.checked_shl(u32::try_from(line).unwrap()).unwrap()
}

/// The parts the host sent in `exchange`, from its file.
fn parts_of_host(exchange: u8) -> Vec<CarriedPart> {
    let mut parts = Vec::new();
    let mut rest = HOST_FILE;
    while !rest.is_empty() {
        let (header, after) = rest.split_at(PART_HEADER);
        let (bytes, after) = after.split_at(usize::try_from(number_of(header, PART_LENGTH)).unwrap());
        if header[PART_EXCHANGE] == exchange {
            parts.push(CarriedPart {
                round: usize::from(header[PART_ROUND]),
                sender: HOST,
                receivers: (0..DEVICES).filter(|line| header[PART_RECEIVERS] & line_bit(*line) != 0).collect(),
                message_length: u64::from(number_of(header, PART_MESSAGE)),
                offset: u64::from(number_of(header, PART_OFFSET)),
                bytes: bytes.to_vec(),
            });
        }
        rest = after;
    }
    parts
}

/// The record that `device` wrote in the startup in which it was named `key`, held outside.
fn record_of_external_key(device: usize, limits: CoreLimits, key: &[u8]) -> Vec<u8> {
    let first = fresh_device(SUITE, device, KeyLocation::External, limits);
    store_all(first.core);
    let suite = u32::from(SUITE.value());
    // SAFETY: the core is live and the bytes are the test's.
    let named = unsafe { cpb_core_set_external_device_key(first.core, suite, key.as_ptr(), key.len()) };
    assert_eq!(status(named), Status::Ok);
    let [(kind, record)] = <[(u32, Vec<u8>); 1]>::try_from(written_records(first.core)).unwrap();
    assert_eq!(kind, RecordKind::DeviceKey.value());
    record
}

/// The device of line `device` of the group, with `limits`, with its records given back and its session
/// started.
pub(crate) fn device_of_group(device: usize, limits: CoreLimits) -> Device {
    let location = if device == EXTERNAL_MEMBER { KeyLocation::External } else { KeyLocation::InLibrary };
    let made = fresh_device(SUITE, device, location, limits);
    let core = made.core;
    for entry in entries().iter().filter(|entry| entry.device == device) {
        let named;
        let (kind, bytes) = if entry.what == ENTRY_EXTERNAL_KEY {
            named = record_of_external_key(device, limits, entry.bytes);
            (RecordKind::DeviceKey.value(), &named[..])
        } else {
            assert_eq!(entry.what, ENTRY_RECORD);
            (entry.kind, entry.bytes)
        };
        let length = u64::try_from(bytes.len()).unwrap();
        // SAFETY: the core is live and the bytes are the test's.
        let given = unsafe { cpb_core_load_record(core, kind, entry.index, length, 0, bytes.as_ptr(), bytes.len()) };
        assert_eq!(status(given), Status::Ok, "entry of kind {} of device {device}", entry.kind);
    }
    store_all(core);
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_start_session(core, START_TIME) }), Status::Ok);
    store_all(core);
    made.with_current_reference()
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
        let known = devices.iter().position(|device| same_device(&device.reference, &peer.device));
        // The core in the place of the host has no key in a build without the host part.
        let device = if cfg!(feature = "host") { known.unwrap() } else { known.unwrap_or(HOST) };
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

/// Asks the first member for a peer and for its address with an output over another pointer of the
/// call, or in the memory of the core: each call is refused, and writes nothing.
fn refuse_the_peer_outputs_given_memory_twice(devices: &[Device]) {
    /// The word of memory given twice at which a time lies inside the reference the memory starts with.
    const INSIDE: usize = 1;
    let first = devices[FIRST_MEMBER].core;
    let host = devices[HOST].reference;
    let mut start = vec![host.length];
    start.extend_from_slice(&host.bytes);
    let mut taken = Vec::new();
    let mut note = |name: &'static str, given: u32, unchanged: bool| {
        if status(given) != Status::InvalidArgument || !unchanged {
            taken.push((name, status(given)));
        }
    };
    let mut address = TransportAddressFields { length: 0, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
    let mut last_received = 0;
    // SAFETY: the core is live and every pointer is to memory of the test.
    let address_of = |device, to, when| unsafe { cpb_core_get_peer_address(first, device, 0, to, when) };

    let mut shared = Shared::starting_with(&start);
    let given = address_of(shared.at(0), shared.at(0), &raw mut last_received);
    note("the address over the device", given, shared.is_unchanged());
    let given = address_of(shared.at(0), &raw mut address, shared.at(INSIDE));
    note("the time in the device", given, shared.is_unchanged());
    let mut shared = Shared::new();
    let given = address_of(&raw const host, shared.at(0), shared.at(INSIDE));
    note("the address over the time", given, shared.is_unchanged());
    // The memory of a core starts where its handle points.
    // SAFETY: the core is live.
    let given = unsafe { cpb_core_get_peer(first, 0, first.cast()) };
    note("a peer in the memory of the core", given, true);
    let given = address_of(&raw const host, first.cast(), &raw mut last_received);
    note("the address in the memory of the core", given, true);
    let given = address_of(&raw const host, &raw mut address, first.cast());
    note("the time in the memory of the core", given, true);
    assert_eq!(taken, []);
    assert_eq!((address.length, last_received), (0, 0));
}

/// Asks the first member for a peer it holds, with a structure that states fewer bytes than it has: each call is
/// refused and writes nothing. A core that holds no such peer refuses a structure of any size.
fn refuse_a_peer_in_a_structure_too_small(devices: &[Device]) {
    let whole = size_of::<PeerStateFields>();
    for stated in [whole.checked_sub(1).unwrap(), 0] {
        let mut peer = core::mem::MaybeUninit::<PeerStateFields>::uninit();
        let bytes = peer.as_mut_ptr().cast::<u8>();
        // SAFETY: the structure has `whole` bytes, is aligned and starts with a `uint32_t`.
        let before = unsafe {
            bytes.write_bytes(u8::MAX, whole);
            peer.as_mut_ptr().cast::<u32>().write(u32::try_from(stated).unwrap());
            core::slice::from_raw_parts(bytes, whole).to_vec()
        };
        // SAFETY: the core is live and the structure is the test's.
        let given = unsafe { cpb_core_get_peer(devices[FIRST_MEMBER].core, 0, peer.as_mut_ptr()) };
        assert_eq!(status(given), Status::InvalidArgument, "{stated} bytes stated");
        // SAFETY: every byte was written above.
        let after = unsafe { core::slice::from_raw_parts(bytes, whole) };
        assert_eq!(after, before, "{stated} bytes stated");
    }
}

/// Asks the first member for the address of a peer it holds, named by a reference in the memory of its core: the
/// call is refused and writes nothing. The same reference in memory of the application gives the address.
fn refuse_a_device_named_in_the_memory_of_the_core(devices: &[Device]) {
    let first = &devices[FIRST_MEMBER];
    let named = devices[SECOND_MEMBER].reference;
    // SAFETY: the place is past what the core needs, which it leaves alone, and holds a key reference.
    unsafe { first.spare.write(named) };
    let asked = |device: *const KeyReferenceFields| {
        let mut address = TransportAddressFields { length: u8::MAX, bytes: [u8::MAX; MAX_TRANSPORT_ADDRESS_LENGTH] };
        let mut last_received = u64::MAX;
        // SAFETY: the core is live and every pointer is to memory of the test.
        let given =
            unsafe { cpb_core_get_peer_address(first.core, device, 0, &raw mut address, &raw mut last_received) };
        (status(given), address.length, address.bytes, last_received)
    };
    let untouched = (u8::MAX, [u8::MAX; MAX_TRANSPORT_ADDRESS_LENGTH], u64::MAX);
    assert_eq!(asked(first.spare), (Status::InvalidArgument, untouched.0, untouched.1, untouched.2));
    let second = devices[SECOND_MEMBER].address;
    assert_eq!(asked(&raw const named), (Status::Ok, ADDRESS_LENGTH, second.bytes, START_TIME));
}

/// A transfer of the first member to the second, with one data packet.
fn send_a_transfer_to_the_second_member(group: &mut Group) {
    let devices = &group.devices;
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
    group.settle(LATER_TIME);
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
fn suspend_and_lift_the_first_member(group: &mut Group) {
    let first = group.devices[FIRST_MEMBER].core;
    let from_first = group.devices[FIRST_MEMBER].reference;
    let host = group.devices[HOST].core;
    let done = if cfg!(feature = "host") { Status::Ok } else { Status::NotBuilt };
    // SAFETY: the core is live and the pointer is to a value of the test.
    assert_eq!(status(unsafe { cpb_core_suspend_member(host, LATER_TIME, &raw const from_first) }), done);
    store_all(host);
    group.settle(LATER_TIME);
    let kinds: Vec<u32> = event_kinds(first).into_iter().map(|(kind, _, _)| kind).collect();
    assert!(kinds.contains(&EVENT_KIND_SUSPENSION_CHANGED), "{kinds:?}");
    assert!(state_of(first).suspended);
    // SAFETY: as above.
    assert_eq!(status(unsafe { cpb_core_cancel_suspension(host, LATER_TIME, &raw const from_first) }), done);
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_certify_group_state(host, LATER_TIME) }), done);
    store_all(host);
    group.settle(LATER_TIME);
    assert!(!state_of(first).suspended);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "four cores sign and check P-256 signatures, about an hour under Miri; the same group runs \
              under ASan and UBSan in crates/cpb-ffi/c/link_check.c"
)]
fn a_group_lives_through_the_exported_functions() {
    let mut group = Group { devices: group(), exchanges: 0, sent_by_host: Vec::new() };
    cancel_the_signature_request(&group.devices);
    assert!(group.settle(START_TIME) > 0);
    for member in [FIRST_MEMBER, SECOND_MEMBER] {
        let kinds: Vec<u32> = event_kinds(group.devices[member].core).into_iter().map(|(kind, _, _)| kind).collect();
        assert!(kinds.contains(&EVENT_KIND_READY), "member {member}: {kinds:?}");
    }
    check_the_peers_of_the_first_member(&group.devices);
    refuse_the_peer_outputs_given_memory_twice(&group.devices);
    refuse_a_peer_in_a_structure_too_small(&group.devices);
    refuse_a_device_named_in_the_memory_of_the_core(&group.devices);
    send_a_transfer_to_the_second_member(&mut group);
    suspend_and_lift_the_first_member(&mut group);
    if !cfg!(feature = "host") {
        assert!(group.sent_by_host.is_empty(), "the core in the place of the host sends nothing");
    } else if std::env::var_os(WRITE_VARIABLE).is_some() {
        std::fs::write(HOST_FILE_PATH, &group.sent_by_host).unwrap();
    } else {
        assert!(group.sent_by_host == HOST_FILE, "run the test with {WRITE_VARIABLE} set to write the file");
    }
}
