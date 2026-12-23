// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The devices the tests of the exported functions drive: the memory, the core and the transport address
//! of each, made as a C program makes them, with the host part in the build or without it.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library"))]
#![allow(unsafe_code, reason = "each device is made by the exported functions with the pointers of the test")]

use core::ffi::c_void;
use core::ptr::null_mut;

use cpb::codec::CipherSuite;
use cpb::device::names::KeyLocation;
use cpb::status::Status;

use crate::core_api::*;

/// The suite of the group.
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
pub(crate) const ADDRESS_LENGTH: u8 = 1;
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
    #[cfg_attr(not(feature = "host"), expect(dead_code, reason = "only a device beside a host sends messages"))]
    pub(crate) address: TransportAddressFields,
    #[cfg_attr(not(feature = "host"), expect(dead_code, reason = "only a device beside a host sends messages"))]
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

/// A new core with `limits` and random bytes of its own, at the transport address of `device`, without a
/// device key.
pub(crate) fn fresh_device(device: usize, location: KeyLocation, limits: CoreLimits) -> Device {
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
