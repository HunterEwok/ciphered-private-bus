// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of the exchanges share: devices of one group in one process, each a core with its
//! protocols, made and driven by the exported functions alone, as a C program drives them.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library", feature = "host"))]
#![allow(unsafe_code, reason = "each call of an exported function passes the pointers of the test")]

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::null_mut;

use cpb::codec::CipherSuite;
use cpb::device::names::KeyLocation;
use cpb::device::transmit::{DESTINATION_ALL_DEVICES, DESTINATION_DEVICE};
use cpb::status::Status;
use cpb_ffi::core_api::*;
use cpb_ffi::peer_api::cpb_core_receive;
use cpb_ffi::session_api::{Transmit, cpb_core_poll_transmit};

use crate::ProtocolsStatus;
use crate::membership_api::{MembershipHostHandle, cpb_membership_host_handle_event};
use crate::memory::ProtocolsHandle;
use crate::setup_api::*;
use crate::standard_api::*;
use crate::structures::*;
use crate::tests::enumerated;

/// The records of a group of four devices (its form is in
/// `crates/cpb/src/device/unit_interface_group.rs`), of which the tests start those of [`STARTED`].
const GROUP: &[u8] = include_bytes!("../../cpb-ffi/testdata/group-of-four.bin");
/// The fields of an entry of the file: the device, what the entry is, the kind of the record, its
/// index, the length of its bytes.
const ENTRY_DEVICE: usize = 0;
const ENTRY_KIND: core::ops::Range<usize> = 2..4;
const ENTRY_INDEX: core::ops::Range<usize> = 4..8;
const ENTRY_LENGTH: core::ops::Range<usize> = 8..12;
const ENTRY_HEADER: usize = ENTRY_LENGTH.end;
/// The devices of the file the tests start: the host of the group, and two other members.
const STARTED: [u8; 3] = [0, 1, 2];
/// Under Miri only the host and one member, because each pair of devices opens a session of its own.
/// Without the host no device is ready.
const DEVICES: usize = if cfg!(miri) { 2 } else { STARTED.len() };
/// The two that send to each other, by their place in [`STARTED`].
pub(crate) const LAMP: usize = 0;
pub(crate) const PHONE: usize = 1;
/// Random bytes the application gives a core, another byte for each device.
const ENTROPY_LENGTH: usize = 48;
const START: u64 = 1_000;
/// Rounds after which a network that still carries messages is taken for one that never stops.
const MANY_ROUNDS: usize = 64;
const ADDRESS_LENGTH: u8 = 1;
/// The packets a core takes in a transfer of a protocol without a limit of its own.
pub(crate) const DEFAULT_RECEIVE_LIMIT: u32 = 4;
/// Transfers each core holds open.
pub(crate) const MAX_OPEN_TRANSFERS: u32 = 4;
pub(crate) const RECEIVE_WINDOW: u32 = 64;

/// A protocol for private use whose requests are executed at most once.
pub(crate) const LOCK: u16 = 0xF001;
/// A protocol for private use whose requests say their mode in their first byte.
pub(crate) const MIXED: u16 = 0xF002;
/// A protocol for private use that does not use the form.
pub(crate) const FILES: u16 = 0xF003;
/// The appearance of a desk light.
pub(crate) const DESK_LIGHT: u16 = 0x0585;
/// The first byte of an idempotent request of [`MIXED`].
pub(crate) const READ: u8 = 1;
/// That of a request of the mode at most once.
pub(crate) const WRITE: u8 = 2;
/// The packets of the longest response a device takes.
pub(crate) const RESPONSE_PACKETS: u32 = 3;

pub(crate) const CORE_LIMITS: CoreLimits = CoreLimits {
    max_peers: 4,
    max_open_transfers: MAX_OPEN_TRANSFERS,
    max_queued_packets: 2,
    receive_window: RECEIVE_WINDOW,
    max_hosted_members: 4,
    kept_owner_key_updates: 2,
    max_hosted_epochs: 2,
    max_admission_requests: 1,
    max_bootstrapping_codes: 1,
    max_copied_keys: 4,
    max_message_part: 4096,
    max_queued_outputs: 32,
    max_log_records: 64,
    max_addresses_per_peer: 2,
};

pub(crate) const LIMITS: LimitsFields = LimitsFields {
    max_exchanges: 3,
    longest_request_sent: 3,
    max_outgoing_messages: 3,
    longest_message_sent: 3,
    max_incoming_messages: 3,
    longest_message_taken: 3,
    max_messages_per_sender: 2,
    max_request_records: 3,
    max_request_sources: 3,
    max_remembered_transfers: 4,
    max_protocols: 8,
    max_exceptions: 2,
    max_log_records: 32,
};

/// What memory of the application holds before the library writes it: the library may not count on zeros.
pub(crate) const NOT_ZERO: u8 = 0xA5;

/// A block of memory with the alignment the header asks for.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub(crate) struct Block([u8; MEMORY_ALIGNMENT]);

/// Aligned memory of at least `size` bytes. Every byte is written at first, but the library puts values
/// into it whose gaps between their fields are not.
#[derive(Clone)]
pub(crate) struct Memory(Vec<MaybeUninit<Block>>);

impl Memory {
    pub(crate) fn new(size: usize) -> Self {
        Self(vec![MaybeUninit::new(Block([NOT_ZERO; MEMORY_ALIGNMENT])); size.div_ceil(MEMORY_ALIGNMENT)])
    }

    pub(crate) fn start(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }

    /// The bytes from `start` to the end. All of them are ones the library has not written or has
    /// erased: its values have gaps between their fields, which hold nothing that can be read.
    pub(crate) fn bytes_from(&self, start: usize) -> Vec<u8> {
        let place = self.0.as_ptr().cast::<u8>();
        // SAFETY: each position is inside the memory, and the caller names bytes that are set.
        (start..size_of_val(self.0.as_slice())).map(|position| unsafe { place.add(position).read() }).collect()
    }
}

/// A structure of zeros with its `struct_size`, as a C program prepares it.
pub(crate) fn empty<T>() -> T {
    let mut structure = MaybeUninit::<T>::zeroed();
    // SAFETY: each structure of the header the tests make begins with `struct_size` and is plain data,
    // of which zeros are a value.
    unsafe {
        structure.as_mut_ptr().cast::<u32>().write(u32::try_from(size_of::<T>()).unwrap());
        structure.assume_init()
    }
}

/// What `fill` writes into a structure with its `struct_size` and no zeros in any other byte: the library
/// writes every field itself. `None` when there is nothing to give.
pub(crate) fn polled<T>(fill: impl FnOnce(*mut T) -> u32) -> Option<T> {
    let mut structure = MaybeUninit::<T>::uninit();
    // SAFETY: as in `empty`; the library has written the whole structure when it says so.
    unsafe {
        structure.as_mut_ptr().write_bytes(NOT_ZERO, 1);
        structure.as_mut_ptr().cast::<u32>().write(u32::try_from(size_of::<T>()).unwrap());
        let status = fill(structure.as_mut_ptr());
        if status == ProtocolsStatus::Empty.value() {
            return None;
        }
        ok(status);
        Some(structure.assume_init())
    }
}

#[track_caller]
pub(crate) fn check(value: u32, expected: ProtocolsStatus) {
    assert_eq!(ProtocolsStatus::from_value(value), Some(expected));
}

#[track_caller]
pub(crate) fn ok(value: u32) {
    check(value, ProtocolsStatus::Ok);
}

#[track_caller]
pub(crate) fn core_ok(value: u32) {
    assert_eq!(Status::from_value(value), Some(Status::Ok));
}

/// The bytes the library lends.
pub(crate) fn bytes_of(lent: LentBytes) -> Vec<u8> {
    if lent.length == 0 {
        assert!(lent.bytes.is_null());
        return Vec::new();
    }
    // SAFETY: the library lends `length` bytes until the next call, and the tests copy them before.
    unsafe { core::slice::from_raw_parts(lent.bytes, lent.length) }.to_vec()
}

pub(crate) fn text_of(lent: LentBytes) -> String {
    String::from_utf8(bytes_of(lent)).unwrap()
}

pub(crate) fn same_device(first: &KeyReferenceFields, second: &KeyReferenceFields) -> bool {
    let used = |reference: &KeyReferenceFields| reference.bytes[..usize::from(reference.length)].to_vec();
    used(first) == used(second)
}

pub(crate) fn config() -> ConfigFields {
    ConfigFields { limits: LIMITS, max_open_transfers: MAX_OPEN_TRANSFERS, receive_window: RECEIVE_WINDOW, ..empty() }
}

/// The first byte of the requests of [`MIXED`] of each mode: the context of [`mode_of_mixed`].
struct FirstBytes {
    idempotent: u8,
    at_most_once: u8,
}

static FIRST_BYTES: FirstBytes = FirstBytes { idempotent: READ, at_most_once: WRITE };

/// The mode of a request of [`MIXED`].
unsafe extern "C" fn mode_of_mixed(context: *mut c_void, first_part: *const u8, length: usize) -> u32 {
    // SAFETY: the context is the one of the definition; the library passes `length` bytes.
    let (known, first) = unsafe { (&*context.cast::<FirstBytes>(), (length > 0).then(|| first_part.read())) };
    enumerated(match first {
        Some(first) if first == known.idempotent => "CPB_REQUEST_MODE_IDEMPOTENT",
        Some(first) if first == known.at_most_once => "CPB_REQUEST_MODE_AT_MOST_ONCE",
        _ => "CPB_REQUEST_MODE_NOT_TOLD",
    })
}

/// One device: its core and its protocols, each in memory of its own.
pub(crate) struct Device {
    _core_memory: Memory,
    _protocols_memory: Memory,
    definitions: Vec<*mut DefinitionFields>,
    pub(crate) core: *mut CoreHandle,
    pub(crate) protocols: *mut ProtocolsHandle,
    /// The host of Membership Request, which then takes the events of the core; null if there is none.
    pub(crate) host: *mut MembershipHostHandle,
    pub(crate) reference: KeyReferenceFields,
    address: TransportAddressFields,
    /// Whether the application also gives each event to `cpb_protocols_handle_event`, before and after the host.
    pub(crate) gives_events_to_both: bool,
    /// The kinds of the events of the core that are for the application.
    pub(crate) for_application: Vec<u32>,
}

impl Drop for Device {
    fn drop(&mut self) {
        for definition in self.definitions.drain(..) {
            // SAFETY: `Box::into_raw` made it, and no call uses the definitions any more.
            drop(unsafe { Box::from_raw(definition) });
        }
    }
}

/// The definitions of the protocols for private use.
fn definitions() -> Vec<DefinitionFields> {
    let form = DefinitionFields {
        form: enumerated("CPB_PROTOCOL_FORM_REQUEST_RESPONSE"),
        longest_request: 2,
        longest_response: RESPONSE_PACKETS,
        ..empty()
    };
    vec![
        DefinitionFields {
            number: LOCK,
            private_name: c"com.example.lock".as_ptr(),
            mode: enumerated("CPB_REQUEST_MODE_AT_MOST_ONCE"),
            notifications: enumerated("CPB_NOTIFICATIONS_TAKEN_ONCE_EACH"),
            longest_notification: 3,
            ..form
        },
        DefinitionFields {
            number: MIXED,
            private_name: c"com.example.mixed".as_ptr(),
            mode: enumerated("CPB_REQUEST_MODE_NOT_TOLD"),
            mode_of_request: Some(mode_of_mixed),
            mode_context: (&raw const FIRST_BYTES).cast_mut().cast(),
            notifications: enumerated("CPB_NOTIFICATIONS_TAKEN_NONE"),
            ..form
        },
        DefinitionFields {
            number: FILES,
            form: enumerated("CPB_PROTOCOL_FORM_OTHER"),
            private_name: c"com.example.files".as_ptr(),
            longest_transfer: 8,
            ..empty()
        },
    ]
}

fn state_of(core: *mut CoreHandle) -> CoreStateFields {
    let mut state = empty();
    // SAFETY: the core is live and the structure is the test's.
    core_ok(unsafe { cpb_core_get_state(core, &raw mut state) });
    state
}

/// Polls and confirms every record `core` has waiting.
fn store_all(core: *mut CoreHandle) {
    loop {
        let mut store: Store = empty();
        // SAFETY: the core is live and the structure is the test's.
        let polled = unsafe { cpb_core_poll_store(core, &raw mut store) };
        if polled == Status::Empty.value() {
            return;
        }
        core_ok(polled);
        let end = store.offset.checked_add(u64::try_from(store.part.length).unwrap()).unwrap();
        if end == store.record_length {
            // SAFETY: the core is live.
            core_ok(unsafe { cpb_core_confirm_store(core, store.store_id, Status::Ok.value(), 0) });
        }
    }
}

fn number(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |value, byte| value << u8::BITS | u32::from(*byte))
}

/// A new core of `device`, without its records.
pub(crate) fn new_core(device: usize) -> (Memory, *mut CoreHandle) {
    let suites = [u32::from(CipherSuite::P256ChaCha20Poly1305Sha256.value())];
    let config = CoreConfig {
        struct_size: u32::try_from(size_of::<CoreConfig>()).unwrap(),
        cipher_suites: suites.as_ptr(),
        cipher_suite_count: 1,
        limits: CORE_LIMITS,
        device_key_location: KeyLocation::InLibrary.value(),
        default_receive_limit: DEFAULT_RECEIVE_LIMIT,
    };
    let mut size = 0;
    let mut core = null_mut();
    let entropy = [u8::try_from(device).unwrap(); ENTROPY_LENGTH];
    // SAFETY: every pointer is to a value of this function, and the memory lives as long as the core.
    unsafe {
        core_ok(cpb_core_memory_size(&raw const config, &raw mut size));
        let mut memory = Memory::new(size);
        core_ok(cpb_core_init(&raw mut core, memory.start(), size, &raw const config));
        core_ok(cpb_core_add_entropy(core, entropy.as_ptr(), entropy.len()));
        (memory, core)
    }
}

/// The protocols of `core`, in memory of their own.
pub(crate) fn new_protocols(core: *mut CoreHandle) -> (Memory, *mut ProtocolsHandle) {
    let config = config();
    let mut size = 0;
    let mut protocols = null_mut();
    // SAFETY: as in `new_core`.
    unsafe {
        ok(cpb_protocols_memory_size(&raw const config, &raw mut size));
        let mut memory = Memory::new(size);
        ok(cpb_protocols_init(&raw mut protocols, memory.start(), size, &raw const config, core));
        (memory, protocols)
    }
}

fn address_of(device: usize) -> TransportAddressFields {
    let mut address = TransportAddressFields { length: ADDRESS_LENGTH, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
    address.bytes[0] = u8::try_from(device).unwrap();
    address
}

impl Device {
    /// A device outside the group, with a device key.
    fn outside_the_group(device: usize) -> Self {
        let (core_memory, core) = new_core(device);
        let (protocols_memory, protocols) = new_protocols(core);
        let suite = u32::from(CipherSuite::P256ChaCha20Poly1305Sha256.value());
        // SAFETY: the core is live.
        unsafe {
            // The record of the random seed is written before a key is made of it.
            assert_eq!(cpb_core_generate_device_key(core, suite), Status::SeedNotStored.value());
            store_all(core);
            core_ok(cpb_core_generate_device_key(core, suite));
        }
        store_all(core);
        Self {
            _core_memory: core_memory,
            _protocols_memory: protocols_memory,
            definitions: Vec::new(),
            core,
            protocols,
            host: null_mut(),
            gives_events_to_both: false,
            reference: state_of(core).device,
            address: address_of(device),
            for_application: Vec::new(),
        }
    }

    fn start(device: usize) -> Self {
        let (core_memory, core) = new_core(device);
        let (protocols_memory, protocols) = new_protocols(core);
        let address = address_of(device);
        let mut rest = GROUP;
        while !rest.is_empty() {
            let (header, after) = rest.split_at(ENTRY_HEADER);
            let length = number(&header[ENTRY_LENGTH]);
            let (record, after) = after.split_at(usize::try_from(length).unwrap());
            if header[ENTRY_DEVICE] == STARTED[device] {
                let (kind, index) = (number(&header[ENTRY_KIND]), number(&header[ENTRY_INDEX]));
                // SAFETY: the core is live and the bytes are the file's.
                core_ok(unsafe {
                    cpb_core_load_record(core, kind, index, u64::from(length), 0, record.as_ptr(), record.len())
                });
            }
            rest = after;
        }
        store_all(core);
        let mut kept = Vec::new();
        for definition in definitions() {
            let definition = Box::into_raw(Box::new(definition));
            kept.push(definition);
            // SAFETY: both handles are live, and the definition lives as long as the device.
            ok(unsafe { cpb_protocols_define_protocol(protocols, core, definition) });
        }
        // SAFETY: both handles are live; the texts are static.
        unsafe {
            ok(cpb_protocols_define_echo(protocols, core, true));
            let every = enumerated("CPB_NOTIFICATIONS_TAKEN_EVERY");
            ok(cpb_protocols_define_device_description(protocols, core, true, RESPONSE_PACKETS, every, 1));
            ok(cpb_protocols_define_transfer_receipt(protocols, core, true));
            let texts = [c"Example Ltd".as_ptr(), c"Lamp 3".as_ptr()];
            ok(cpb_protocols_set_description_texts(protocols, texts[0], texts[1], core::ptr::null()));
            ok(cpb_protocols_set_device_kind(protocols, DESK_LIGHT, c"linux".as_ptr(), c"6.12".as_ptr()));
            core_ok(cpb_core_start_session(core, START));
        }
        store_all(core);
        Self {
            _core_memory: core_memory,
            _protocols_memory: protocols_memory,
            definitions: kept,
            core,
            protocols,
            host: null_mut(),
            gives_events_to_both: false,
            reference: state_of(core).device,
            address,
            for_application: Vec::new(),
        }
    }

    /// Gives the events of the core to the protocols.
    fn take_events(&mut self, now: u64) {
        store_all(self.core);
        loop {
            let mut event: EventFields = empty();
            let mut taken = false;
            // SAFETY: both handles are live and the structures are the test's.
            unsafe {
                let polled = cpb_core_poll_event(self.core, &raw mut event);
                if polled == Status::Empty.value() {
                    return;
                }
                core_ok(polled);
                let (given, place) = (&raw const event, &raw mut taken);
                let give_it_again = || {
                    if self.gives_events_to_both {
                        let mut is_taken = false;
                        ok(cpb_protocols_handle_event(self.protocols, self.core, now, given, &raw mut is_taken));
                    }
                };
                give_it_again();
                ok(if self.host.is_null() {
                    cpb_protocols_handle_event(self.protocols, self.core, now, given, place)
                } else {
                    cpb_membership_host_handle_event(self.host, self.protocols, self.core, now, given, place)
                });
                give_it_again();
            }
            if !taken {
                self.for_application.push(event.kind);
            }
        }
    }

    /// The next event of the protocols, if there is one.
    pub(crate) fn poll(&self) -> Option<ProtocolsEventFields> {
        // SAFETY: the handle is live, and the structure is the one to fill.
        polled(|event| unsafe { cpb_protocols_poll_event(self.protocols, event) })
    }

    /// The next event of the protocols.
    pub(crate) fn event(&self) -> ProtocolsEventFields {
        self.poll().unwrap()
    }

    pub(crate) fn has_no_event(&self) {
        assert!(self.poll().is_none());
    }

    /// The log records the protocols have waiting.
    pub(crate) fn log(&self) -> Vec<ProtocolsLogRecordFields> {
        // SAFETY: as in `poll`.
        core::iter::from_fn(|| polled(|record| unsafe { cpb_protocols_poll_log(self.protocols, record) })).collect()
    }
}

/// The devices and the time.
pub(crate) struct Network {
    pub(crate) devices: Vec<Device>,
    pub(crate) now: u64,
}

impl Network {
    pub(crate) fn new() -> Self {
        let mut network = Self { devices: (0..DEVICES).map(Device::start).collect(), now: START };
        network.run();
        for device in &network.devices {
            assert!(state_of(device.core).ready);
            assert!(device.log().is_empty());
        }
        network.forget_what_was_told();
        network
    }

    /// Adds a device outside the group; its place among the devices.
    pub(crate) fn add_new_device(&mut self) -> usize {
        let place = self.devices.len();
        self.devices.push(Device::outside_the_group(place));
        place
    }

    /// Leaves out the log records and the events for the application that nobody looked at.
    pub(crate) fn forget_what_was_told(&mut self) {
        for device in &mut self.devices {
            let _ = device.log();
            device.for_application.clear();
        }
    }

    /// The next message that `from` sends; its bytes are lent until the next call of its core.
    fn next_message(&self, from: usize) -> Option<Transmit> {
        let mut transmit: Transmit = empty();
        // SAFETY: the core is live and the structure is the test's.
        let polled = unsafe { cpb_core_poll_transmit(self.devices[from].core, &raw mut transmit) };
        if polled == Status::Empty.value() {
            return None;
        }
        core_ok(polled);
        assert_eq!(u64::try_from(transmit.part.length).unwrap(), transmit.message_length, "one part");
        Some(transmit)
    }

    /// Loses every message that `from` has to send; how many there were.
    pub(crate) fn lose_messages_of(&self, from: usize) -> usize {
        core::iter::from_fn(|| self.next_message(from)).count()
    }

    /// Takes the next message of `from` to every device it is for; whether there was one.
    fn carry(&mut self, from: usize) -> bool {
        let Some(transmit) = self.next_message(from) else { return false };
        let message = bytes_of(transmit.part);
        let address = self.devices[from].address;
        let destination = transmit.destination;
        for to in (0..self.devices.len()).filter(|to| *to != from) {
            let receiver = &self.devices[to];
            let reaches = match destination.kind {
                DESTINATION_ALL_DEVICES => true,
                DESTINATION_DEVICE => same_device(&destination.device, &receiver.reference),
                _ => destination.transport_address.bytes == receiver.address.bytes,
            };
            if reaches {
                // SAFETY: the core is live and the pointers are to values of this function. A message the
                // core discards is lost.
                let _ = unsafe {
                    cpb_core_receive(
                        receiver.core,
                        self.now,
                        &raw const address,
                        transmit.message_length,
                        0,
                        message.as_ptr(),
                        message.len(),
                    )
                };
                let now = self.now;
                self.devices[to].take_events(now);
            }
        }
        true
    }

    /// Carries messages until there are none.
    pub(crate) fn run(&mut self) {
        for _ in 0..MANY_ROUNDS {
            let mut moved = false;
            for device in 0..self.devices.len() {
                let now = self.now;
                self.devices[device].take_events(now);
                while self.carry(device) {
                    moved = true;
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the devices go on sending");
    }

    /// Begins a new session of `device`.
    pub(crate) fn restart_session(&mut self, device: usize) {
        self.now = self.now.checked_add(1).unwrap();
        // SAFETY: the core is live.
        core_ok(unsafe { cpb_core_start_session(self.devices[device].core, self.now) });
        self.run();
    }

    /// The handles of a device, the reference of the other of the two and the time.
    pub(crate) fn at(&self, device: usize) -> (*mut ProtocolsHandle, *mut CoreHandle, KeyReferenceFields, u64) {
        let other = if device == LAMP { PHONE } else { LAMP };
        let here = &self.devices[device];
        (here.protocols, here.core, self.devices[other].reference, self.now)
    }
}
