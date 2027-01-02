// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The devices the tests of the exported functions drive: the memory, the core and the transport address
//! of each, made as a C program makes them, with the host part in the build or without it.

#![cfg(all(
    feature = "key-in-library",
    any(
        feature = "suite-0x0001",
        all(
            feature = "host",
            any(
                feature = "suite-0x0002",
                feature = "suite-0x0003",
                feature = "suite-0x0004",
                feature = "suite-0x0005",
                feature = "suite-0x0006"
            )
        )
    )
))]
#![allow(unsafe_code, reason = "each device is made by the exported functions with the pointers of the test")]

use core::ffi::c_void;
use core::ptr::null_mut;
use core::slice;

use cpb::codec::CipherSuite;
use cpb::device::names::KeyLocation;
use cpb::device::transmit::{DESTINATION_ALL_DEVICES, DESTINATION_DEVICE, DESTINATION_REPLY};
use cpb::status::Status;

use crate::core_api::*;
use crate::peer_api::cpb_core_receive;
use crate::session_api::{Transmit, cpb_core_poll_transmit};
use crate::stack_tests::make_public;

/// The suite of the group of four.
#[cfg(feature = "suite-0x0001")]
pub(crate) const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;
/// The place of a device outside the group.
const OUTSIDE: usize = 4;
/// Random bytes the application gives: the least a core takes for its first seed.
const ENTROPY_LENGTH: usize = 48;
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
/// The owner key updates each core keeps: the fewest of a host.
const KEPT_UPDATES: u32 = 2;
/// The limits of the cores: room for the whole group, its transfers and its records in parts.
pub(crate) const GROUP_LIMITS: CoreLimits = CoreLimits {
    max_peers: GROUP_SIZE,
    max_open_transfers: TRANSFERS,
    max_queued_packets: TRANSFERS,
    receive_window: WINDOW,
    max_hosted_members: if cfg!(feature = "host") { GROUP_SIZE } else { 0 },
    kept_owner_key_updates: KEPT_UPDATES,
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
pub(crate) const ADDRESS_LENGTH: u8 = 1;
/// The most rounds of carrying messages before the group is taken as settled.
const MOST_ROUNDS: usize = 16;
/// The code of the storage under a store that succeeded.
const NO_UNDERLYING_CODE: i32 = 0;

/// A block of memory with the alignment the header asks for.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Block([u8; MEMORY_ALIGNMENT]);

/// One device of the group: its memory, its core, its transport address and its key reference.
pub(crate) struct Device {
    _memory: Vec<Block>,
    pub(crate) core: *mut CoreHandle,
    /// Room for a key reference in the memory of the core, past what the core needs.
    pub(crate) spare: *mut KeyReferenceFields,
    pub(crate) address: TransportAddressFields,
    pub(crate) reference: KeyReferenceFields,
}

impl Device {
    /// The device with the reference of the key its core holds now.
    pub(crate) fn with_current_reference(self) -> Self {
        Self { reference: state_of(self.core).device, ..self }
    }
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
    written_records(core);
}

/// Polls and confirms every record `core` has waiting; the kind and the bytes of each, none for a deleted one.
pub(crate) fn written_records(core: *mut CoreHandle) -> Vec<(u32, Vec<u8>)> {
    let (mut records, mut record) = (Vec::new(), Vec::new());
    loop {
        // SAFETY: `Store` is plain data; the size is set as the caller sets it.
        let mut store: Store = unsafe { core::mem::zeroed() };
        store.struct_size = u32::try_from(size_of::<Store>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_store(core, &raw mut store) });
        if polled == Status::Empty {
            return records;
        }
        assert_eq!(polled, Status::Ok);
        if store.part.length > 0 {
            // SAFETY: the core lends the part until the next call into it.
            record.extend_from_slice(unsafe { slice::from_raw_parts(store.part.bytes, store.part.length) });
        }
        if u64::try_from(record.len()).unwrap() == store.record_length {
            if !store.secret {
                make_public(0, &record);
            }
            records.push((store.record_kind, core::mem::take(&mut record)));
            // SAFETY: the core is live.
            let confirmed =
                unsafe { cpb_core_confirm_store(core, store.store_id, Status::Ok.value(), NO_UNDERLYING_CODE) };
            assert_eq!(status(confirmed), Status::Ok);
        }
    }
}

/// A new core of `suite` with `limits` and random bytes of its own, at the transport address of `device`, without a
/// device key.
pub(crate) fn fresh_device(suite: CipherSuite, device: usize, location: KeyLocation, limits: CoreLimits) -> Device {
    let suites = [u32::from(suite.value())];
    let config = config(&suites, location, limits);
    let mut size = 0;
    // SAFETY: both pointers are to values of the test.
    assert_eq!(status(unsafe { cpb_core_memory_size(&raw const config, &raw mut size) }), Status::Ok);
    let needed = size.next_multiple_of(MEMORY_ALIGNMENT);
    let size = needed.checked_add(size_of::<KeyReferenceFields>()).unwrap();
    let mut memory = vec![Block([0; MEMORY_ALIGNMENT]); size.div_ceil(MEMORY_ALIGNMENT)];
    let start = memory.as_mut_ptr().cast::<c_void>();
    let mut core = null_mut();
    // SAFETY: the memory is aligned, has `size` bytes and lives as long as the device.
    let made = unsafe { cpb_core_init(&raw mut core, start, size, &raw const config) };
    assert_eq!(status(made), Status::Ok);
    let entropy = [ENTROPY_BYTES[device]; ENTROPY_LENGTH];
    // SAFETY: the core is live and the bytes are the test's.
    assert_eq!(status(unsafe { cpb_core_add_entropy(core, entropy.as_ptr(), entropy.len()) }), Status::Ok);
    let mut address = TransportAddressFields { length: ADDRESS_LENGTH, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
    address.bytes[..usize::from(ADDRESS_LENGTH)].fill(u8::try_from(device).unwrap());
    // SAFETY: inside the memory.
    let spare = unsafe { start.byte_add(needed) }.cast();
    Device { _memory: memory, core, spare, address, reference: state_of(core).device }
}

/// A device outside any group, with `limits` and a device key made in the library.
#[cfg(feature = "suite-0x0001")]
pub(crate) fn device_outside(limits: CoreLimits) -> Device {
    device_with_key(SUITE, OUTSIDE, limits)
}

/// The new device `device` of `suite`, with `limits` and a device key made in the library.
pub(crate) fn device_with_key(suite: CipherSuite, device: usize, limits: CoreLimits) -> Device {
    let made = fresh_device(suite, device, KeyLocation::InLibrary, limits);
    let suite = u32::from(suite.value());
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_generate_device_key(made.core, suite) }), Status::SeedNotStored);
    store_all(made.core);
    // SAFETY: the core is live.
    assert_eq!(status(unsafe { cpb_core_generate_device_key(made.core, suite) }), Status::Ok);
    store_all(made.core);
    made.with_current_reference()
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

/// One part of a message on its way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CarriedPart {
    /// The round of carrying in which it was sent.
    pub(crate) round: usize,
    /// The place of the device that sent it.
    pub(crate) sender: usize,
    /// The places of the devices it reaches.
    pub(crate) receivers: Vec<usize>,
    pub(crate) message_length: u64,
    pub(crate) offset: u64,
    pub(crate) bytes: Vec<u8>,
}

/// Carries the messages of every device to the devices they are for until none sends more, and
/// confirms the records each writes; the parts carried.
#[cfg(feature = "host")]
pub(crate) fn settle(devices: &[Device], now: u64) -> Vec<CarriedPart> {
    settle_with(devices, &[], now)
}

/// Carries the messages of every device, and the parts `sent` each at the beginning of its round, to the
/// devices they are for until none sends more, and confirms the records each writes; the parts of the devices.
pub(crate) fn settle_with(devices: &[Device], sent: &[CarriedPart], now: u64) -> Vec<CarriedPart> {
    let mut carried = Vec::new();
    for round in 0..MOST_ROUNDS {
        sent.iter().filter(|part| part.round == round).for_each(|part| give_part(part, devices, now));
        let before = carried.len();
        for sender in 0..devices.len() {
            while let Some(part) = next_part(devices, sender, round) {
                give_part(&part, devices, now);
                carried.push(part);
            }
        }
        for device in devices {
            store_all(device.core);
        }
        if carried.len() == before && sent.iter().all(|part| part.round <= round) {
            return carried;
        }
    }
    panic!("the group does not settle");
}

/// The next part `sender` has to send in `round`, if any, with the devices its destination names.
fn next_part(devices: &[Device], sender: usize, round: usize) -> Option<CarriedPart> {
    // SAFETY: plain data, filled by the call.
    let mut transmit: Transmit = unsafe { core::mem::zeroed() };
    transmit.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
    // SAFETY: the core is live and the structure is the test's.
    let polled = status(unsafe { cpb_core_poll_transmit(devices[sender].core, &raw mut transmit) });
    if polled == Status::Empty {
        return None;
    }
    assert_eq!(polled, Status::Ok);
    let destination = transmit.destination;
    let reaches = |receiver: &Device| match destination.kind {
        DESTINATION_ALL_DEVICES => true,
        DESTINATION_DEVICE => same_device(&destination.device, &receiver.reference),
        DESTINATION_REPLY => {
            destination.transport_address.length == receiver.address.length
                && destination.transport_address.bytes == receiver.address.bytes
        }
        other => panic!("destination kind {other}"),
    };
    let others = devices.iter().enumerate().filter(|(place, _)| *place != sender);
    let bytes = if transmit.part.length == 0 {
        Vec::new()
    } else {
        // SAFETY: the part is lent until the next call of the sender, and has bytes.
        unsafe { slice::from_raw_parts(transmit.part.bytes, transmit.part.length) }.to_vec()
    };
    make_public(transmit.offset, &bytes);
    Some(CarriedPart {
        round,
        sender,
        receivers: others.filter(|(_, device)| reaches(device)).map(|(place, _)| place).collect(),
        message_length: transmit.message_length,
        offset: transmit.offset,
        bytes,
    })
}

/// Gives `part` to the devices it reaches, whatever each answers.
fn give_part(part: &CarriedPart, devices: &[Device], now: u64) {
    let from = devices[part.sender].address;
    for receiver in &part.receivers {
        // SAFETY: the core is live and the pointers are to values of the test.
        let _ = unsafe {
            cpb_core_receive(
                devices[*receiver].core,
                now,
                &raw const from,
                part.message_length,
                part.offset,
                part.bytes.as_ptr(),
                part.bytes.len(),
            )
        };
    }
}
