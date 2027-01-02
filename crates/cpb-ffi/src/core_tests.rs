// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the life of a core, called as a C program calls them: through pointers into
//! memory of the test's own, null, misaligned or too small where a test says so.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;
use core::ptr::{null, null_mut};

use cpb::codec::{CipherSuite, Number, REGISTERED_SUITES};
use cpb::crypto::suite_crypto;
use cpb::device::events::Event;
use cpb::device::names::{GroupStateSource, KeyLocation, RecordKind, Role, Rule, StopReason};
use cpb::device::records::RECORD_HEADER_LENGTH;
use cpb::status::Status;

use crate::core_api::*;
use crate::fields::tests::written_whole;
use crate::host_api::{cpb_core_cancel_suspension, cpb_core_certify_group_state, cpb_core_suspend_member};
use crate::peer_api::{cpb_core_get_peer_address, cpb_core_receive};
use crate::transfer_api::{
    cpb_core_cancel_transfer, cpb_core_forget_transfers, cpb_core_open_transfer, cpb_core_send_data,
};
use crate::{SuiteLengths, cpb_get_suite_lengths};

/// Random bytes the application gives: the least a core takes for its first seed.
pub(super) const ENTROPY_LENGTH: usize = 48;
/// The random bytes of these tests.
const ENTROPY_BYTE: u8 = 0x5A;
/// The longest part of a record the cores of these tests lend.
pub(super) const TEST_MESSAGE_PART: u32 = 16;
/// Records and events a core of these tests holds waiting.
const TEST_QUEUED_OUTPUTS: u32 = 4;
/// Log records a core of these tests holds waiting.
const TEST_LOG_RECORDS: u32 = 8;
/// Transport addresses per device.
const TEST_ADDRESSES_PER_PEER: u32 = 1;
/// The time the tests start their sessions at, in milliseconds.
pub(super) const START_TIME: u64 = 1_000;
/// The time between two calls of a test that reads the time of each.
const TIME_STEP: u64 = 250;
/// The value of a store that names no record.
pub(super) const NO_SUCH_STORE: u32 = 0xFFFF;
/// A byte of a public key held outside the core: the core checks only its length.
const EXTERNAL_KEY_BYTE: u8 = 0x04;
/// Bytes of `boot_count` in the record of the boot count and the seed, after its header.
const BOOT_COUNT_LENGTH: usize = 4;
/// The longest part of a record the tests give back.
const LOAD_PART: usize = 7;
/// The capacity of the buffer for a description, enough for one in debug mode.
const DESCRIPTION_CAPACITY: usize = 1024;

/// A block of memory with the alignment the header asks for.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Block([u8; MEMORY_ALIGNMENT]);

const _: () = assert!(align_of::<Block>() == MEMORY_ALIGNMENT, "a block has the alignment of the memory");

/// Memory for a core, aligned to `CPB_MEMORY_ALIGNMENT` and filled with a byte that is not zero.
pub(super) struct Memory {
    blocks: Vec<Block>,
    length: usize,
}

impl Memory {
    const FILL: u8 = 0xA5;

    pub(super) fn new(size: usize) -> Self {
        Self { blocks: vec![Block([Self::FILL; MEMORY_ALIGNMENT]); size.div_ceil(MEMORY_ALIGNMENT)], length: size }
    }

    pub(super) fn start(&mut self) -> *mut c_void {
        self.blocks.as_mut_ptr().cast()
    }

    /// The `length` bytes asked for, without the rest of the last block.
    pub(super) fn bytes(&self) -> &[u8] {
        // SAFETY: the blocks are plain bytes, at least `length` of them, read while nothing writes them.
        unsafe { core::slice::from_raw_parts(self.blocks.as_ptr().cast::<u8>(), self.length) }
    }

    /// The last `count` of those bytes. The rest is not read, so a core that lies there stays live.
    pub(super) fn last_bytes(&self, count: usize) -> Vec<u8> {
        let before = self.length.checked_sub(count).unwrap();
        // SAFETY: the `count` bytes behind the first `before` of `length`, read while nothing writes them.
        unsafe { core::slice::from_raw_parts(self.blocks.as_ptr().cast::<u8>().add(before), count) }.to_vec()
    }
}

/// The first suite of this build.
pub(super) fn first_suite() -> CipherSuite {
    REGISTERED_SUITES.into_iter().find(|suite| suite_crypto(*suite).is_some()).unwrap()
}

/// The suite values of a configuration with the first suite of this build.
pub(super) fn suite_values() -> [u32; 1] {
    [u32::from(first_suite().value())]
}

/// A configuration of the first minor version for `suites`, with the key at `location`.
pub(super) fn config(suites: &[u32], location: KeyLocation) -> CoreConfig {
    CoreConfig {
        struct_size: u32::try_from(size_of::<CoreConfig>()).unwrap(),
        cipher_suites: suites.as_ptr(),
        cipher_suite_count: u32::try_from(suites.len()).unwrap(),
        limits: CoreLimits {
            max_message_part: TEST_MESSAGE_PART,
            max_queued_outputs: TEST_QUEUED_OUTPUTS,
            max_log_records: TEST_LOG_RECORDS,
            max_addresses_per_peer: TEST_ADDRESSES_PER_PEER,
            ..CoreLimits::default()
        },
        device_key_location: location.value(),
        default_receive_limit: 0,
    }
}

/// The memory size for `config`, or the status.
fn memory_size(config: &CoreConfig) -> Result<usize, u32> {
    let mut size = 0;
    // SAFETY: both pointers are to values of the test.
    let status = unsafe { cpb_core_memory_size(config, &raw mut size) };
    if status == Status::Ok.value() { Ok(size) } else { Err(status) }
}

/// A core made in new memory of the size it needs.
pub(super) fn make_core(config: &CoreConfig) -> (Memory, *mut CoreHandle) {
    let size = memory_size(config).unwrap();
    let mut memory = Memory::new(size);
    let mut handle = null_mut();
    // SAFETY: the memory is aligned, has `size` bytes and lives as long as the test uses the core.
    let status = unsafe { cpb_core_init(&raw mut handle, memory.start(), size, config) };
    assert_eq!(status, Status::Ok.value());
    assert_eq!(handle.cast::<c_void>(), memory.start());
    (memory, handle)
}

/// Nkd of the first suite, from the interface.
fn device_public_key_length() -> usize {
    let mut lengths =
        SuiteLengths { struct_size: u32::try_from(size_of::<SuiteLengths>()).unwrap(), ..Default::default() };
    // SAFETY: a structure of the test of the size it states.
    assert_eq!(unsafe { cpb_get_suite_lengths(suite_values()[0], &raw mut lengths) }, Status::Ok.value());
    usize::try_from(lengths.device_public_key).unwrap()
}

/// An empty `cpb_store` of the first minor version.
fn empty_store() -> Store {
    Store {
        struct_size: u32::try_from(size_of::<Store>()).unwrap(),
        store_id: 0,
        operation: 0,
        secret: false,
        record_version: 0,
        record_kind: 0,
        record_index: 0,
        record_length: 0,
        offset: 0,
        part: LentBytes { bytes: null(), length: 0 },
    }
}

/// An empty `cpb_log_record` of the first minor version.
fn empty_log_record() -> LogRecordFields {
    LogRecordFields {
        struct_size: u32::try_from(size_of::<LogRecordFields>()).unwrap(),
        level: 0,
        status: 0,
        check: 0,
        section: null(),
        message_kind: 0,
        packet_kind: 0,
        device: KeyReferenceFields { length: 0, bytes: [0; cpb::device::log::MAX_HASH_LENGTH] },
        transfer_number: 0,
        packet_number: 0,
        underlying_code: 0,
        source_location: null(),
        dropped_before: 0,
        time: 0,
        diagnostics: 0,
    }
}

/// An empty `cpb_core_state` of the first minor version.
pub(super) fn empty_state() -> CoreStateFields {
    CoreStateFields {
        struct_size: u32::try_from(size_of::<CoreStateFields>()).unwrap(),
        role: 0,
        stop_reason: 0,
        cipher_suite: 0,
        epoch: 0,
        group_state_number: 0,
        host_number: 0,
        boot_count: 0,
        ready: false,
        suspended: false,
        waits_for_owner_key_updates: false,
        device: KeyReferenceFields { length: 0, bytes: [0; cpb::device::log::MAX_HASH_LENGTH] },
        state_version: 0,
        peer_count: 0,
        application_data_hash: ApplicationDataHashFields { length: 0, bytes: [0; cpb::device::log::MAX_HASH_LENGTH] },
    }
}

/// One record polled whole through the interface.
pub(super) struct PolledRecord {
    store_id: u32,
    pub(super) kind: u32,
    secret: bool,
    pub(super) bytes: Vec<u8>,
}

/// Polls every part of the next record, `None` when none waits.
pub(super) fn poll_record(handle: *mut CoreHandle) -> Option<PolledRecord> {
    let mut polled: Option<PolledRecord> = None;
    loop {
        let mut store = empty_store();
        // SAFETY: a live core and a structure of the test of the size it states.
        let status = unsafe { cpb_core_poll_store(handle, &raw mut store) };
        if status == Status::Empty.value() {
            assert!(polled.is_none(), "a record stops before its end");
            return None;
        }
        assert_eq!(status, Status::Ok.value());
        let length = store.part.length;
        assert!(length <= usize::try_from(TEST_MESSAGE_PART).unwrap());
        // A record of no bytes, as a deletion, lends a null pointer.
        let part: &[u8] = if length == 0 {
            assert!(store.part.bytes.is_null());
            &[]
        } else {
            // SAFETY: the core lends `length` bytes there until the next call into it.
            unsafe { core::slice::from_raw_parts(store.part.bytes, length) }
        };
        let record = polled.get_or_insert_with(|| PolledRecord {
            store_id: store.store_id,
            kind: store.record_kind,
            secret: store.secret,
            bytes: Vec::new(),
        });
        assert_eq!(record.store_id, store.store_id);
        assert_eq!(u64::try_from(record.bytes.len()).unwrap(), store.offset);
        record.bytes.extend_from_slice(part);
        if u64::try_from(record.bytes.len()).unwrap() == store.record_length {
            return polled;
        }
    }
}

/// Polls every waiting record and confirms each as written; gives their kinds in order.
pub(super) fn store_all(handle: *mut CoreHandle) -> Vec<PolledRecord> {
    let mut records = Vec::new();
    while let Some(record) = poll_record(handle) {
        // SAFETY: a live core.
        let status = unsafe { cpb_core_confirm_store(handle, record.store_id, Status::Ok.value(), 0) };
        assert_eq!(status, Status::Ok.value());
        records.push(record);
    }
    records
}

/// Gives the core the random bytes of these tests.
pub(super) fn add_entropy(handle: *mut CoreHandle) {
    let entropy = [ENTROPY_BYTE; ENTROPY_LENGTH];
    // SAFETY: a live core and bytes of the test.
    assert_eq!(unsafe { cpb_core_add_entropy(handle, entropy.as_ptr(), entropy.len()) }, Status::Ok.value());
}

/// Names a public key held outside the core.
pub(super) fn set_external_key(handle: *mut CoreHandle) -> Vec<u8> {
    let key = vec![EXTERNAL_KEY_BYTE; device_public_key_length()];
    // SAFETY: a live core and bytes of the test.
    let status = unsafe { cpb_core_set_external_device_key(handle, suite_values()[0], key.as_ptr(), key.len()) };
    assert_eq!(status, Status::Ok.value());
    key
}

/// Gives back `bytes` as the record `kind` with index 0, in parts.
pub(super) fn load(handle: *mut CoreHandle, kind: u32, bytes: &[u8]) -> u32 {
    let length = u64::try_from(bytes.len()).unwrap();
    let mut offset = 0_u64;
    for part in bytes.chunks(LOAD_PART) {
        // SAFETY: a live core and bytes of the test.
        let status = unsafe { cpb_core_load_record(handle, kind, 0, length, offset, part.as_ptr(), part.len()) };
        if status != Status::Ok.value() {
            return status;
        }
        offset = offset.checked_add(u64::try_from(part.len()).unwrap()).unwrap();
    }
    Status::Ok.value()
}

/// An empty `cpb_event` of the first minor version.
fn empty_event() -> EventFields {
    EventFields {
        struct_size: u32::try_from(size_of::<EventFields>()).unwrap(),
        kind: u32::MAX,
        state_version: 0,
        detail: EventDetail { short_code: EventShortCode { failures: 0, failures_in_a_row: 0, close_reason: 0 } },
    }
}

/// An event as the library writes it, into a structure of the test.
fn event_fields(event: Event, state_version: u64, struct_size: u32, lent: EventLent<'_>) -> EventFields {
    event_written(event, state_version, struct_size, lent).0
}

/// An event as the library writes it, and its bytes, each written.
fn event_written(event: Event, state_version: u64, struct_size: u32, lent: EventLent<'_>) -> (EventFields, Vec<u8>) {
    // SAFETY: the check gives a structure of the test, aligned and of its whole size.
    written_whole(|out| unsafe { write_event(out, &event, state_version, struct_size, lent) })
}

/// The description of a log record, through the interface.
fn describe(record: &LogRecordFields) -> String {
    describe_at(record)
}

/// The description of the log record `record` points to, through the interface.
fn describe_at(record: *const LogRecordFields) -> String {
    let mut text = [c_char::default(); DESCRIPTION_CAPACITY];
    let mut length = 0;
    // SAFETY: a record the library filled, a buffer of the test of the capacity given.
    let status = unsafe { cpb_describe_log_record(record, text.as_mut_ptr(), text.len(), &raw mut length) };
    assert_eq!(status, Status::Ok.value());
    // SAFETY: the library wrote a NUL-terminated text into the buffer.
    let described = unsafe { CStr::from_ptr(text.as_ptr()) }.to_str().unwrap().to_owned();
    assert_eq!(described.len(), length);
    described
}

#[test]
fn the_memory_size_refuses_what_is_not_a_configuration() {
    let suites = suite_values();
    let good = config(&suites, KeyLocation::External);
    let size = memory_size(&good).unwrap();
    assert!(size > size_of::<CoreLimits>());

    let mut size_out = 0;
    // SAFETY: null pointers, which the function refuses.
    assert_eq!(unsafe { cpb_core_memory_size(null(), &raw mut size_out) }, Status::InvalidArgument.value());
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_memory_size(&raw const good, null_mut()) }, Status::InvalidArgument.value());

    let mut short = good;
    short.struct_size = u32::try_from(size_of::<CoreConfig>()).unwrap().checked_sub(1).unwrap();
    assert_eq!(memory_size(&short), Err(Status::InvalidArgument.value()));

    let mut no_suites = good;
    no_suites.cipher_suites = null();
    assert_eq!(memory_size(&no_suites), Err(Status::InvalidArgument.value()));

    let unknown = [u32::from(u16::MAX)];
    assert_eq!(memory_size(&config(&unknown, KeyLocation::External)), Err(Status::UnsupportedCipherSuite.value()));

    let twice = [suites[0], suites[0]];
    assert_eq!(memory_size(&config(&twice, KeyLocation::External)), Err(Status::InvalidArgument.value()));

    let mut no_location = good;
    no_location.device_key_location = u32::MAX;
    assert_eq!(memory_size(&no_location), Err(Status::InvalidArgument.value()));

    let mut no_part = good;
    no_part.limits.max_message_part = 0;
    assert_eq!(memory_size(&no_part), Err(Status::InvalidArgument.value()));
}

#[test]
fn a_configuration_of_a_host_needs_a_build_with_the_host_and_as_many_lines_as_a_group_state_has() {
    use cpb::device::config::{MAX_HOSTED_MEMBERS, MIN_KEPT_OWNER_KEY_UPDATES};
    let suites = suite_values();
    let of_a_host = if cfg!(feature = "host") { Status::Ok } else { Status::NotBuilt };
    let past_the_most = MAX_HOSTED_MEMBERS.checked_add(1).unwrap();
    for (members, status) in [(0, Status::Ok), (1, of_a_host), (past_the_most, Status::InvalidArgument)] {
        let mut config = config(&suites, KeyLocation::External);
        config.limits.max_hosted_members = members;
        config.limits.kept_owner_key_updates = MIN_KEPT_OWNER_KEY_UPDATES;
        let size = memory_size(&config);
        assert_eq!(size.err().unwrap_or(Status::Ok.value()), status.value(), "{members}");
        // As much memory as a core that never hosts needs is enough to read the configuration.
        let never = CoreConfig { limits: CoreLimits { max_hosted_members: 0, ..config.limits }, ..config };
        let size = size.or_else(|_| memory_size(&never)).unwrap();
        let mut memory = Memory::new(size);
        let mut handle = null_mut();
        // SAFETY: the memory is aligned, has `size` bytes and lives longer than the core.
        let given = unsafe { cpb_core_init(&raw mut handle, memory.start(), size, &raw const config) };
        assert_eq!(given, status.value(), "{members}");
        assert_eq!(handle.is_null(), status != Status::Ok, "{members}");
    }
}

#[test]
fn a_core_lives_at_every_place_aligned_as_the_header_asks() {
    /// The blocks from the start of the memory to each place tried.
    const PLACES: usize = 2;
    let suites = suite_values();
    let config = config(&suites, KeyLocation::External);
    let size = memory_size(&config).unwrap();
    for place in 0..PLACES {
        let before = place.checked_mul(MEMORY_ALIGNMENT).unwrap();
        let mut memory = Memory::new(before.checked_add(size).unwrap());
        // SAFETY: the memory has `size` bytes from `before` on.
        let start = unsafe { memory.start().byte_add(before) };
        let mut handle = null_mut();
        // SAFETY: the memory from `start` is aligned, has `size` bytes and outlives the core.
        let status = unsafe { cpb_core_init(&raw mut handle, start, size, &raw const config) };
        assert_eq!(status, Status::Ok.value());
        // SAFETY: the handle is that of the live core.
        let status = unsafe { cpb_core_wipe(handle) };
        assert_eq!(status, Status::Ok.value());
        let (untouched, wiped) = memory.bytes().split_at(before);
        assert!(untouched.iter().all(|byte| *byte == Memory::FILL));
        assert!(wiped[size_of_val(&WIPED_MARK)..].iter().all(|byte| *byte == 0));
    }
}

#[test]
fn init_refuses_memory_that_is_misaligned_or_too_small() {
    let suites = suite_values();
    let config = config(&suites, KeyLocation::External);
    let size = memory_size(&config).unwrap();
    let larger = size.checked_add(MEMORY_ALIGNMENT).unwrap();
    let mut memory = Memory::new(larger);
    let mut handle = null_mut();

    // SAFETY: the memory has `larger` bytes; a pointer one byte in is misaligned and refused.
    let misaligned = unsafe { memory.start().byte_add(1) };
    // SAFETY: as above.
    let status = unsafe { cpb_core_init(&raw mut handle, misaligned, size, &raw const config) };
    assert_eq!(status, Status::MisalignedMemory.value());

    let short = size.checked_sub(1).unwrap();
    // SAFETY: the memory has more than `short` bytes.
    let status = unsafe { cpb_core_init(&raw mut handle, memory.start(), short, &raw const config) };
    assert_eq!(status, Status::MemoryTooSmall.value());

    // SAFETY: a null pointer for the handle, which the function refuses.
    let status = unsafe { cpb_core_init(null_mut(), memory.start(), size, &raw const config) };
    assert_eq!(status, Status::InvalidArgument.value());
    // SAFETY: null memory, which the function refuses.
    let status = unsafe { cpb_core_init(&raw mut handle, null_mut(), size, &raw const config) };
    assert_eq!(status, Status::InvalidArgument.value());
    assert!(handle.is_null(), "a refused init gives no core");
    assert!(memory.bytes().iter().all(|byte| *byte == Memory::FILL), "a refused init writes nothing");
}

#[test]
fn memory_that_holds_no_core_is_refused() {
    let mut memory = Memory::new(size_of::<Block>());
    let handle = memory.start().cast::<CoreHandle>();
    // SAFETY: the memory has at least the four bytes of a mark, which are not one.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::InvalidArgument.value());
    // SAFETY: a null handle, which the function refuses.
    assert_eq!(unsafe { cpb_core_wipe(null_mut()) }, Status::InvalidArgument.value());
}

#[test]
fn a_core_lives_through_its_key_its_session_and_its_wipe() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    add_entropy(handle);
    let key = set_external_key(handle);

    let mut buffer = vec![0; key.len()];
    let mut length = 0;
    // SAFETY: a live core, a buffer one byte short of the key.
    let status = unsafe { cpb_core_get_device_key(handle, buffer.as_mut_ptr(), key.len() - 1, &raw mut length) };
    assert_eq!((status, length), (Status::BufferTooSmall.value(), key.len()));
    // SAFETY: a live core, a buffer of the key's length.
    let status = unsafe { cpb_core_get_device_key(handle, buffer.as_mut_ptr(), buffer.len(), &raw mut length) };
    assert_eq!((status, length), (Status::Ok.value(), key.len()));
    assert_eq!(buffer, key);
    for (buffer, capacity, length) in
        [(buffer.as_mut_ptr(), buffer.len(), null_mut()), (null_mut(), 1, &raw mut length)]
    {
        // SAFETY: a live core; the pointers are null or to values of the test.
        let status = unsafe { cpb_core_get_device_key(handle, buffer, capacity, length) };
        assert_eq!(status, Status::InvalidArgument.value());
    }

    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::Ok.value());
    let records = store_all(handle);
    let kinds: Vec<u32> = records.iter().map(|record| record.kind).collect();
    assert_eq!(kinds, [RecordKind::DeviceKey.value(), RecordKind::BootCountAndSeed.value()]);
    assert!(!records[0].secret, "a key held outside is no secret");
    assert!(records[1].secret, "the seed is a secret");

    let mut state = empty_state();
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_get_state(handle, &raw mut state) }, Status::Ok.value());
    assert_eq!(state.boot_count, 1);
    assert_eq!(state.struct_size, u32::try_from(size_of::<CoreStateFields>()).unwrap());
    assert_ne!(state.device.length, 0, "the device key has a key reference");

    // SAFETY: a live core.
    let wiped = unsafe { cpb_core_wipe(handle) };
    assert_eq!(wiped, Status::Ok.value());
    let bytes = memory.bytes();
    assert_eq!(bytes[..size_of::<u32>()], WIPED_MARK.to_ne_bytes());
    assert!(bytes[size_of::<u32>()..].iter().all(|byte| *byte == 0), "the wipe leaves only the mark");
    // SAFETY: a wiped core: its mark stays.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::WrongState.value());
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::WrongState.value());
    let mut state = empty_state();
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_get_state(handle, &raw mut state) }, Status::WrongState.value());
    // Also with arguments a live core would refuse.
    let mut length = 0_usize;
    for (buffer, capacity, length) in [(null_mut(), 0, null_mut()), (null_mut(), 1, &raw mut length)] {
        // SAFETY: as above; the pointers are null or to a value of the test.
        let status = unsafe { cpb_core_get_device_key(handle, buffer, capacity, length) };
        assert_eq!(status, Status::WrongState.value());
    }
    drop(memory);
}

#[test]
fn the_host_functions_answer_a_core_that_is_no_host() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    add_entropy(handle);
    set_external_key(handle);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::Ok.value());
    store_all(handle);
    let (not_host, no_member) = if cfg!(feature = "host") {
        (Status::NotHost.value(), Status::InvalidArgument.value())
    } else {
        (Status::NotBuilt.value(), Status::NotBuilt.value())
    };
    // SAFETY: a live core outside any group.
    assert_eq!(unsafe { cpb_core_certify_group_state(handle, START_TIME) }, not_host);
    // SAFETY: a live core and a null key reference, which the functions refuse.
    assert_eq!(unsafe { cpb_core_suspend_member(handle, START_TIME, null()) }, no_member);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_cancel_suspension(handle, START_TIME, null()) }, no_member);
    drop(memory);
}

#[test]
fn a_function_of_a_part_left_out_answers_not_built_whatever_its_arguments() {
    let (not_host, no_key) = (
        if cfg!(feature = "host") { Status::InvalidArgument.value() } else { Status::NotBuilt.value() },
        if cfg!(feature = "key-in-library") { Status::InvalidArgument.value() } else { Status::NotBuilt.value() },
    );
    // SAFETY: a null core, which the functions read only when their part is built.
    assert_eq!(unsafe { cpb_core_certify_group_state(null_mut(), START_TIME) }, not_host);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_suspend_member(null_mut(), START_TIME, null()) }, not_host);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_cancel_suspension(null_mut(), START_TIME, null()) }, not_host);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_generate_device_key(null_mut(), u32::from(first_suite().value())) }, no_key);

    // Also on a wiped core, which answers every other function WRONG_STATE.
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    let wrong_state = Status::WrongState.value();
    let (not_host, no_key) = (
        if cfg!(feature = "host") { wrong_state } else { Status::NotBuilt.value() },
        if cfg!(feature = "key-in-library") { wrong_state } else { Status::NotBuilt.value() },
    );
    // SAFETY: a wiped core.
    assert_eq!(unsafe { cpb_core_certify_group_state(handle, START_TIME) }, not_host);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_suspend_member(handle, START_TIME, null()) }, not_host);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_cancel_suspension(handle, START_TIME, null()) }, not_host);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_generate_device_key(handle, u32::from(first_suite().value())) }, no_key);
    drop(memory);
}

#[test]
fn a_build_without_the_host_takes_no_record_of_a_host() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let host_records = [
        RecordKind::FullGroupState,
        RecordKind::GroupStateCertificate,
        RecordKind::OwnerKeyUpdate,
        RecordKind::OldestKeptEpoch,
        RecordKind::HostedGroup,
        RecordKind::AdmissionRequest,
        RecordKind::RecoveryKeyProof,
        RecordKind::ApprovedChange,
    ];
    let record = [0_u8; LOAD_PART];
    for kind in RecordKind::ALL {
        let status = load(handle, kind.value(), &record);
        let left_out = !cfg!(feature = "host") && host_records.contains(&kind);
        assert_eq!(status == Status::NotBuilt.value(), left_out, "{kind:?}");
        if left_out {
            let mut logged = empty_log_record();
            // SAFETY: a live core and a structure of the test.
            assert_eq!(unsafe { cpb_core_last_error(handle, &raw mut logged) }, Status::Ok.value());
            assert_eq!(logged.status, Status::NotBuilt.value());
        }
    }
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

/// The functions of the core for a host, each with arguments of the test; what each answers.
fn answers_of_the_host_functions(core: &mut cpb::device::Core<'_>) -> Vec<Status> {
    const ONE: u32 = 1;
    let key = [EXTERNAL_KEY_BYTE; ENTROPY_LENGTH];
    let mut out = [0; ENTROPY_LENGTH];
    vec![
        core.create_group(suite_values()[0], &key, &key).unwrap_err(),
        core.take_group_copy(START_TIME, u64::from(ONE), 0, &[], &key).unwrap_err(),
        core.update_owner_key(START_TIME, &key, &key).unwrap_err(),
        core.sign_group_closure(&key).unwrap_err(),
        core.draft_begin().unwrap_err(),
        core.draft_add_member(None, &key).unwrap_err(),
        core.draft_remove_member(&key).unwrap_err(),
        core.draft_find_member(&key).unwrap_err(),
        core.draft_set_permissions(0, 0, 0, true).unwrap_err(),
        core.draft_set_session_lifetime(ONE).unwrap_err(),
        core.draft_set_group_name(&key).unwrap_err(),
        core.draft_set_application_data_hash(&key).unwrap_err(),
        core.whole_group_state(GroupStateSource::Draft).unwrap_err(),
        core.whole_group_state_line(GroupStateSource::Copy, 0).unwrap_err(),
        core.permission_run(GroupStateSource::Copy, 0, 0).unwrap_err(),
        core.approve_draft(START_TIME, &key).unwrap_err(),
        core.admission_request(0).unwrap_err(),
        core.drop_admission_request(&key).unwrap_err(),
        core.suspend_member(START_TIME, &key).unwrap_err(),
        core.cancel_suspension(START_TIME, &key).unwrap_err(),
        core.certify_group_state(START_TIME).unwrap_err(),
        core.issue_bootstrapping_code(START_TIME, ONE, None, &mut out).unwrap_err(),
        core.accept_bootstrapping_code(START_TIME, ONE, &key).unwrap_err(),
        core.revoke_bootstrapping_code(START_TIME, ONE).unwrap_err(),
        core.enter_short_code(START_TIME, ONE, &key).unwrap_err(),
    ]
}

#[test]
fn the_core_itself_leaves_out_the_host_in_a_build_without_it() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    // SAFETY: a live core, which nothing else uses during the call.
    let ran = unsafe {
        with_core(handle, |core| {
            // The answer is that of the build whatever the state of the core: also after the wipe, which
            // every function of a build with the host part refuses first.
            for wiped in [false, true] {
                if wiped {
                    core.wipe()?;
                }
                for (place, answer) in answers_of_the_host_functions(core).into_iter().enumerate() {
                    let left_out = !cfg!(feature = "host");
                    assert_eq!(answer == Status::NotBuilt, left_out, "function {place}, wiped {wiped}: {answer:?}");
                }
                // Its own check of the records of a host, beside that of `cpb_core_load_record`.
                let record = [0; LOAD_PART];
                let length = u64::try_from(record.len()).unwrap();
                for kind in RecordKind::ALL {
                    let left_out = kind.is_kept_by_host() && !cfg!(feature = "host");
                    let answer = core.load_record(kind.value(), 0, length, 0, &record).unwrap_err();
                    assert_eq!(answer == Status::NotBuilt, left_out, "{kind:?}, wiped {wiped}");
                }
            }
            Ok(())
        })
    };
    assert_eq!(ran, Status::Ok.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn a_failed_call_is_a_log_record_the_last_error_and_a_description() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let mut record = empty_log_record();
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_last_error(handle, &raw mut record) }, Status::Empty.value());

    // SAFETY: a live core; the store names no record.
    let status = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
    assert_eq!(status, Status::InvalidArgument.value());
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_last_error(handle, &raw mut record) }, Status::Ok.value());
    assert_eq!(record.status, Status::InvalidArgument.value());
    assert_eq!(record.check, Rule::None.value(), "no check of the format names a wrong argument");
    assert!(!record.section.is_null() && !record.source_location.is_null());
    assert_eq!(record.struct_size, u32::try_from(size_of::<LogRecordFields>()).unwrap());

    let mut polled = empty_log_record();
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_poll_log(handle, &raw mut polled) }, Status::Ok.value());
    assert_eq!(polled.status, record.status);
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_poll_log(handle, &raw mut polled) }, Status::Empty.value());

    let release = describe(&record);
    assert!(!release.is_empty());
    let mut follows_build = record;
    follows_build.diagnostics = cpb::device::names::DiagnosticsMode::FollowBuild.value();
    let mut text = [c_char::default(); DESCRIPTION_CAPACITY];
    let mut length = 0;
    // SAFETY: a record of the test and a buffer of the test.
    let status =
        unsafe { cpb_describe_log_record(&raw const follows_build, text.as_mut_ptr(), text.len(), &raw mut length) };
    assert_eq!(status, Status::InvalidArgument.value(), "a record holds the mode in force: release or debug");
    let mut debug = record;
    debug.diagnostics = cpb::device::names::DiagnosticsMode::Debug.value();
    let described = describe(&debug);
    assert!(described.starts_with(&release));
    assert!(described.contains("CPB_STATUS_INVALID_ARGUMENT"), "{described}");

    // A record that states fewer bytes than it has is refused, and neither output is written.
    for stated in [record.struct_size.checked_sub(1).unwrap(), 0] {
        let mut small = record;
        small.struct_size = stated;
        let (mut untouched, mut needed) = ([c_char::MAX; DESCRIPTION_CAPACITY], usize::MAX);
        // SAFETY: a record of the test and a buffer of the test.
        let status = unsafe {
            cpb_describe_log_record(&raw const small, untouched.as_mut_ptr(), untouched.len(), &raw mut needed)
        };
        assert_eq!(status, Status::InvalidArgument.value(), "{stated} bytes stated");
        assert!(needed == usize::MAX && untouched.iter().all(|byte| *byte == c_char::MAX), "{stated} bytes stated");
        assert_eq!(small.struct_size, stated);
    }

    let mut length = 0;
    let mut short = [c_char::default(); 1];
    // SAFETY: a record the library filled and a buffer of one byte.
    let status =
        unsafe { cpb_describe_log_record(&raw const record, short.as_mut_ptr(), short.len(), &raw mut length) };
    assert_eq!(status, Status::BufferTooSmall.value());
    assert_eq!(length, release.len().checked_add(1).unwrap(), "the size needed counts the NUL");

    // SAFETY: a live core; a null structure is refused and logged.
    assert_eq!(unsafe { cpb_core_poll_log(handle, null_mut()) }, Status::InvalidArgument.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

/// Each static text a record of release diagnostics points to stays unread: its description names neither.
#[test]
fn the_description_of_a_release_record_reads_no_text_the_record_points_to() {
    use cpb::device::names::DiagnosticsMode;
    /// An address where no text lies.
    const NO_TEXT: usize = 1;
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    // SAFETY: a live core.
    let set = unsafe { cpb_core_set_diagnostics_mode(handle, DiagnosticsMode::Release.value()) };
    assert_eq!(set, Status::Ok.value());
    // SAFETY: a live core; the store names no record.
    let status = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
    assert_eq!(status, Status::InvalidArgument.value());
    let mut record = last_error(handle);
    let described = describe(&record);
    assert!(!described.is_empty());
    record.section = core::ptr::without_provenance(NO_TEXT);
    record.source_location = core::ptr::without_provenance(NO_TEXT);
    assert_eq!(describe(&record), described);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn every_log_record_holds_the_diagnostics_mode_set() {
    use cpb::device::names::DiagnosticsMode;
    /// A value of no diagnostics mode.
    const NO_MODE: u32 = 3;
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let refused_with = |mode: DiagnosticsMode| {
        // SAFETY: a live core.
        assert_eq!(unsafe { cpb_core_set_diagnostics_mode(handle, mode.value()) }, Status::Ok.value());
        // SAFETY: a live core; the store names no record.
        let status = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
        assert_eq!(status, Status::InvalidArgument.value());
        last_error(handle).diagnostics
    };
    let built = if cfg!(debug_assertions) { DiagnosticsMode::Debug } else { DiagnosticsMode::Release };
    for (mode, held) in [
        (DiagnosticsMode::Release, DiagnosticsMode::Release),
        (DiagnosticsMode::Debug, DiagnosticsMode::Debug),
        (DiagnosticsMode::FollowBuild, built),
        (DiagnosticsMode::Release, DiagnosticsMode::Release),
    ] {
        assert_eq!(refused_with(mode), held.value(), "{mode:?}");
    }
    // A value of no mode is refused, and the mode in force stays.
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_set_diagnostics_mode(handle, NO_MODE) }, Status::InvalidArgument.value());
    assert_eq!(last_error(handle).diagnostics, DiagnosticsMode::Release.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn a_structure_of_a_later_version_keeps_the_bytes_it_adds() {
    /// The bytes a later minor version adds, and what the test fills them with so a write shows.
    const ADDED_BYTES: usize = 16;
    const UNTOUCHED: u8 = 0x7F;
    let size = size_of::<CoreStateFields>();
    let larger = size.checked_add(ADDED_BYTES).unwrap();
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let mut words = vec![u64::MAX; larger.div_ceil(size_of::<u64>())];
    let start = words.as_mut_ptr();
    let structure = start.cast::<CoreStateFields>();
    let bytes = start.cast::<u8>();
    // SAFETY: the words hold at least `larger` bytes; the structure starts at their start, aligned
    // for 64-bit fields.
    unsafe {
        bytes.write_bytes(UNTOUCHED, larger);
        (&raw mut (*structure).struct_size).write(u32::try_from(larger).unwrap());
        assert_eq!(cpb_core_get_state(handle, structure), Status::Ok.value());
        let state = structure.read();
        assert_eq!((state.struct_size, state.role), (u32::try_from(larger).unwrap(), Role::Outside.value()));
        let added = core::slice::from_raw_parts(bytes.add(size), ADDED_BYTES);
        assert_eq!(added, [UNTOUCHED; ADDED_BYTES]);
    }
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

/// The last error of a live core.
pub(super) fn last_error(handle: *mut CoreHandle) -> LogRecordFields {
    let mut record = empty_log_record();
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_last_error(handle, &raw mut record) }, Status::Ok.value());
    record
}

/// The section a log record names.
fn section_of(record: &LogRecordFields) -> &'static CStr {
    // SAFETY: the library names a section by a static text with its NUL.
    unsafe { CStr::from_ptr(record.section) }
}

#[test]
fn a_refusal_at_the_boundary_holds_the_time_of_the_call_and_the_section_of_its_argument() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    add_entropy(handle);
    set_external_key(handle);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::Ok.value());
    let message = [0_u8; 1];
    let length = u64::try_from(message.len()).unwrap();
    let mut number = 0;
    let number = &raw mut number;
    let (mut address, mut reference) = (
        TransportAddressFields { length: 1, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] },
        KeyReferenceFields { length: 1, bytes: [0; cpb::device::log::MAX_HASH_LENGTH] },
    );
    let (mut past_address, mut past_reference) = (address, reference);
    (past_address.length, past_reference.length) = (u8::MAX, u8::MAX);
    let (address, past_address) = (&raw mut address, &raw mut past_address);
    let (reference, past_reference) = (&raw mut reference, &raw mut past_reference);
    // Each call fails at one argument; the first calls read none of the core.
    let calls: [&dyn Fn(u64) -> u32; 10] = [
        // SAFETY: a live core; the address is null.
        &|now| unsafe { cpb_core_receive(handle, now, null(), length, 0, message.as_ptr(), message.len()) },
        // SAFETY: a live core; the address states a length past its bytes.
        &|now| unsafe { cpb_core_receive(handle, now, past_address, length, 0, message.as_ptr(), message.len()) },
        // SAFETY: a live core; the bytes are null with a length.
        &|now| unsafe { cpb_core_receive(handle, now, address, length, 0, null(), message.len()) },
        // SAFETY: a live core; the key reference is null.
        &|now| unsafe { cpb_core_open_transfer(handle, now, null(), 1, 0, number) },
        // SAFETY: a live core; the key reference states a length past its bytes.
        &|now| unsafe { cpb_core_open_transfer(handle, now, past_reference, 1, 0, number) },
        // SAFETY: a live core; the key reference is null.
        &|now| unsafe { cpb_core_send_data(handle, now, null(), 0, 0, false, null(), 0) },
        // SAFETY: as above, with a key reference past its bytes.
        &|now| unsafe { cpb_core_send_data(handle, now, past_reference, 0, 0, false, null(), 0) },
        // SAFETY: a live core; the payload is null with a length.
        &|now| unsafe { cpb_core_send_data(handle, now, reference, 0, 0, false, null(), message.len()) },
        // SAFETY: a live core; the key reference is null.
        &|now| unsafe { cpb_core_cancel_transfer(handle, now, null(), 0) },
        // SAFETY: as above, with a key reference past its bytes.
        &|now| unsafe { cpb_core_cancel_transfer(handle, now, past_reference, 0) },
    ];
    let mut now = START_TIME;
    for call in calls {
        now = now.checked_add(TIME_STEP).unwrap();
        assert_eq!(call(now), Status::InvalidArgument.value());
        let record = last_error(handle);
        assert_eq!((record.status, record.time), (Status::InvalidArgument.value(), now));
        assert_eq!(section_of(&record), cpb::device::failure::SECTION_ARGUMENTS);
    }
    // In a build without the host part each answers NOT_BUILT, also at the time of the call.
    let member_calls: [&dyn Fn(u64) -> u32; 4] = [
        // SAFETY: a live core; the key reference is null.
        &|now| unsafe { cpb_core_suspend_member(handle, now, null()) },
        // SAFETY: as above, with a key reference past its bytes.
        &|now| unsafe { cpb_core_suspend_member(handle, now, past_reference) },
        // SAFETY: a live core; the key reference is null.
        &|now| unsafe { cpb_core_cancel_suspension(handle, now, null()) },
        // SAFETY: as above, with a key reference past its bytes.
        &|now| unsafe { cpb_core_cancel_suspension(handle, now, past_reference) },
    ];
    // SAFETY: a live core.
    let certify: &dyn Fn(u64) -> u32 = &|now| unsafe { cpb_core_certify_group_state(handle, now) };
    let host_calls = member_calls.iter().map(|call| (*call, cfg!(feature = "host"))).chain([(certify, false)]);
    for (call, argument_refused) in host_calls {
        now = now.checked_add(TIME_STEP).unwrap();
        let status = call(now);
        assert_ne!(status, Status::Ok.value());
        let record = last_error(handle);
        assert_eq!((record.status, record.time), (status, now));
        assert_eq!(section_of(&record) == cpb::device::failure::SECTION_ARGUMENTS, argument_refused);
    }

    let mut store = empty_store();
    store.struct_size = 0;
    // SAFETY: a live core and a structure of the test that states a smaller size.
    assert_eq!(unsafe { cpb_core_poll_store(handle, &raw mut store) }, Status::InvalidArgument.value());
    assert_eq!(section_of(&last_error(handle)), cpb::device::failure::SECTION_STRUCTURE_SIZES);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn structures_smaller_than_the_first_version_are_refused() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let mut store = empty_store();
    store.struct_size = u32::try_from(size_of::<Store>()).unwrap().checked_sub(1).unwrap();
    // SAFETY: a live core and a structure of the test that states a smaller size.
    assert_eq!(unsafe { cpb_core_poll_store(handle, &raw mut store) }, Status::InvalidArgument.value());
    let mut state = empty_state();
    state.struct_size = 0;
    // SAFETY: as above.
    assert_eq!(unsafe { cpb_core_get_state(handle, &raw mut state) }, Status::InvalidArgument.value());
    // SAFETY: a live core; bytes that are null with a length are refused.
    assert_eq!(unsafe { cpb_core_add_entropy(handle, null(), ENTROPY_LENGTH) }, Status::InvalidArgument.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn at_the_largest_boot_count_the_core_stops_and_says_so_in_an_event() {
    let suites = suite_values();
    let config = config(&suites, KeyLocation::External);
    let (first_memory, first) = make_core(&config);
    add_entropy(first);
    set_external_key(first);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(first, START_TIME) }, Status::Ok.value());
    let records = store_all(first);
    let (key, mut seed) = (records[0].bytes.clone(), records[1].bytes.clone());
    seed[RECORD_HEADER_LENGTH..RECORD_HEADER_LENGTH + BOOT_COUNT_LENGTH].copy_from_slice(&u32::MAX.to_be_bytes());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(first) }, Status::Ok.value());
    drop(first_memory);

    let (memory, handle) = make_core(&config);
    assert_eq!(load(handle, RecordKind::DeviceKey.value(), &key), Status::Ok.value());
    assert_eq!(load(handle, RecordKind::BootCountAndSeed.value(), &seed), Status::Ok.value());
    let mut event = empty_event();
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_poll_event(handle, &raw mut event) }, Status::Empty.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::Stopped.value());
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_poll_event(handle, &raw mut event) }, Status::Ok.value());
    assert_eq!((event.kind, event.state_version), (cpb::device::events::EVENT_KIND_STOPPED, 1));
    // SAFETY: the kind of the event names the member `stopped`.
    assert_eq!(unsafe { event.detail.stopped }.reason, StopReason::BootCountExhausted.value());
    let mut state = empty_state();
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_get_state(handle, &raw mut state) }, Status::Ok.value());
    assert_eq!((state.role, state.stop_reason), (Role::Stopped.value(), StopReason::BootCountExhausted.value()));
    // SAFETY: a live core and a structure of the test.
    assert_eq!(unsafe { cpb_core_poll_event(handle, &raw mut event) }, Status::Empty.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[cfg(feature = "key-in-library")]
#[test]
fn a_key_made_in_the_library_waits_for_its_seed_to_be_stored() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::InLibrary));
    // SAFETY: a live core without random bytes yet.
    assert_eq!(unsafe { cpb_core_generate_device_key(handle, suites[0]) }, Status::NeedsEntropy.value());
    add_entropy(handle);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_generate_device_key(handle, suites[0]) }, Status::SeedNotStored.value());
    let seed = store_all(handle);
    assert_eq!(seed.iter().map(|record| record.kind).collect::<Vec<_>>(), [RecordKind::BootCountAndSeed.value()]);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_generate_device_key(handle, suites[0]) }, Status::Ok.value());
    let key = store_all(handle);
    assert_eq!(key.iter().map(|record| record.kind).collect::<Vec<_>>(), [RecordKind::DeviceKey.value()]);
    assert!(key[0].secret, "a key in the library is a secret record");
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[cfg(not(feature = "key-in-library"))]
#[test]
fn a_build_without_keys_in_the_library_refuses_them() {
    let suites = suite_values();
    let config = config(&suites, KeyLocation::InLibrary);
    assert_eq!(memory_size(&config), Err(Status::NotBuilt.value()));
}

/// Bytes of the key reference of the event tests.
const EVENT_REFERENCE: [u8; 32] = [0x3C; 32];
/// The display name of the event tests.
const EVENT_NAME: &[u8] = b"kitchen";
/// A `state_version` of the event tests.
const EVENT_VERSION: u64 = 9;

#[test]
fn an_event_about_a_device_gives_the_device_its_name_and_its_mark() {
    use cpb::device::events::{
        EVENT_KIND_KEY_DROPPED, EVENT_KIND_KEY_REVOCATION_CHANGED, EVENT_KIND_PEER_DISPLAY_NAME, EVENT_KIND_READY,
        EVENT_KIND_SUSPENSION_CHANGED, Event, PayloadPlace,
    };
    use cpb::device::log::KeyReference;
    let device = KeyReference::new(&EVENT_REFERENCE).unwrap();
    let cases = [
        (
            Event::PeerDisplayName { device, name: PayloadPlace::new(0, EVENT_NAME.len()) },
            EVENT_KIND_PEER_DISPLAY_NAME,
            EVENT_NAME,
            false,
        ),
        (Event::SuspensionChanged { device, suspended: true }, EVENT_KIND_SUSPENSION_CHANGED, &[][..], true),
        (Event::KeyRevocationChanged { device, revoked: true }, EVENT_KIND_KEY_REVOCATION_CHANGED, &[][..], true),
        (Event::KeyDropped { device }, EVENT_KIND_KEY_DROPPED, &[][..], false),
    ];
    for (event, kind, name, mark) in cases {
        let fields =
            event_fields(event, EVENT_VERSION, u32::MAX, EventLent { bytes: EVENT_NAME, ..EventLent::default() });
        assert_eq!((fields.kind, fields.state_version, fields.struct_size), (kind, EVENT_VERSION, u32::MAX));
        // SAFETY: every event about a device fills the `device` member of the union.
        let detail = unsafe { fields.detail.device };
        assert_eq!(&detail.device.bytes[..EVENT_REFERENCE.len()], EVENT_REFERENCE);
        assert_eq!(detail.display_name.length, name.len(), "only the event of the name gives it");
        if !name.is_empty() {
            assert_eq!(detail.display_name.bytes, EVENT_NAME.as_ptr());
        }
        assert_eq!(detail.suspended, mark);
    }
    assert_eq!(event_fields(Event::Ready, EVENT_VERSION, u32::MAX, EventLent::default()).kind, EVENT_KIND_READY);
}

/// The group's display name in the tests of events.
const EVENT_GROUP_NAME: &[u8] = b"Workshop";
/// The application data hash in the tests of events.
const EVENT_DATA_HASH: &[u8] = &[0xDA; 32];
/// An epoch of the tests of events.
const EVENT_EPOCH: u16 = 3;
/// A group state number of the tests of events.
const EVENT_GROUP_STATE_NUMBER: Number = number_of(17);

/// The number `value`, which a test knows to be one.
const fn number_of(value: u32) -> Number {
    match Number::new(value) {
        Some(number) => number,
        None => panic!("0 is no number"),
    }
}

#[test]
fn an_event_about_a_group_state_lends_its_names_and_the_application_data_hash() {
    use cpb::device::events::{
        EVENT_KIND_CONFLICTING_GROUP_STATE, EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_GROUP_DISPLAY_NAMES,
        EVENT_KIND_GROUP_STATE_ACCEPTED, Event, PayloadPlace,
    };
    let (epoch, group_state_number, role) = (EVENT_EPOCH, EVENT_GROUP_STATE_NUMBER, Role::Member);
    let own_name = PayloadPlace::new(0, EVENT_NAME.len());
    let group_name = PayloadPlace::at(0, EVENT_NAME.len(), EVENT_GROUP_NAME.len());
    let names = EVENT_NAME.len().checked_add(EVENT_GROUP_NAME.len()).unwrap();
    let application_data_hash = PayloadPlace::at(0, names, EVENT_DATA_HASH.len());
    let accepted =
        Event::GroupStateAccepted { epoch, group_state_number, role, own_name, group_name, application_data_hash };
    assert_group_state_event(accepted, EVENT_KIND_GROUP_STATE_ACCEPTED);
    let given_later =
        Event::GroupDisplayNames { epoch, group_state_number, role, own_name, group_name, application_data_hash };
    assert_group_state_event(given_later, EVENT_KIND_GROUP_DISPLAY_NAMES);
    let changed = Event::EpochChanged {
        epoch,
        group_state_number: Some(group_state_number),
        role,
        own_name,
        group_name,
        application_data_hash,
    };
    assert_group_state_event(changed, EVENT_KIND_EPOCH_CHANGED);
    let conflicting =
        Event::ConflictingGroupState { epoch, group_state_number, role, own_name, group_name, application_data_hash };
    assert_group_state_event(conflicting, EVENT_KIND_CONFLICTING_GROUP_STATE);
}

/// Checks the fields of `event`, which is of `kind` and fills the detail of a group state.
fn assert_group_state_event(event: Event, kind: u32) {
    let lent = EventLent {
        bytes: EVENT_NAME,
        group_name: EVENT_GROUP_NAME,
        application_data_hash: EVENT_DATA_HASH,
        code_number: &[],
    };
    let fields = event_fields(event, EVENT_VERSION, u32::MAX, lent);
    assert_eq!(fields.kind, kind);
    // SAFETY: each event about a group state fills the `group_state` member of the union.
    let detail = unsafe { fields.detail.group_state };
    assert_eq!(
        (detail.epoch, detail.group_state_number, detail.role),
        (EVENT_EPOCH, EVENT_GROUP_STATE_NUMBER.get(), Role::Member.value())
    );
    assert_eq!(
        (detail.own_display_name.bytes, detail.own_display_name.length),
        (EVENT_NAME.as_ptr(), EVENT_NAME.len())
    );
    assert_eq!(
        (detail.group_display_name.bytes, detail.group_display_name.length),
        (EVENT_GROUP_NAME.as_ptr(), EVENT_GROUP_NAME.len())
    );
    assert_eq!(
        (detail.application_data_hash.bytes, detail.application_data_hash.length),
        (EVENT_DATA_HASH.as_ptr(), EVENT_DATA_HASH.len())
    );
}

/// A transfer number of the tests of events.
const EVENT_TRANSFER: Number = number_of(9);
/// A packet number of the tests of events.
const EVENT_PACKET: Number = number_of(3);
/// A transfer length of the tests of events.
const EVENT_LENGTH: u32 = 12;
/// A receive limit of the tests of events.
const EVENT_LIMIT: u32 = 10;
/// An application protocol of the tests of events.
const EVENT_PROTOCOL: u16 = 0x0102;
/// A payload of the tests of events.
const EVENT_PAYLOAD: &[u8] = b"payload";

#[test]
fn an_event_about_a_transfer_gives_the_transfer_and_the_payload_lent() {
    use cpb::device::events::{
        EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_TRANSFER_ENDED, EVENT_KIND_TRANSFER_OPENED,
        EVENT_KIND_TRANSFER_WRITABLE, Event, PayloadPlace,
    };
    use cpb::device::log::KeyReference;
    use cpb::device::transfers::{Direction, EndReason, TransferId};
    let device = KeyReference::new(&EVENT_REFERENCE).unwrap();
    let transfer = TransferId { device, direction: Direction::Incoming, transfer_number: EVENT_TRANSFER };
    let check = |fields: &TransferFields| {
        assert_eq!(&fields.peer.bytes[..EVENT_REFERENCE.len()], EVENT_REFERENCE);
        assert_eq!((fields.direction, fields.transfer_number), (Direction::Incoming.value(), EVENT_TRANSFER.get()));
    };
    let opened = Event::TransferOpened {
        transfer,
        max_transfer_length: EVENT_LENGTH,
        receive_limit: EVENT_LIMIT,
        application_protocol: EVENT_PROTOCOL,
    };
    let fields = event_fields(opened, EVENT_VERSION, u32::MAX, EventLent::default());
    assert_eq!(fields.kind, EVENT_KIND_TRANSFER_OPENED);
    // SAFETY: the event fills the `transfer_opened` member of the union.
    let detail = unsafe { fields.detail.transfer_opened };
    check(&detail.transfer);
    assert_eq!(
        (detail.max_transfer_length, detail.receive_limit, detail.application_protocol),
        (EVENT_LENGTH, EVENT_LIMIT, EVENT_PROTOCOL)
    );
    let place = PayloadPlace::new(0, EVENT_PAYLOAD.len());
    let accepted =
        Event::PacketAccepted { transfer, packet_number: EVENT_PACKET, end_of_transfer: true, payload: place };
    let fields =
        event_fields(accepted, EVENT_VERSION, u32::MAX, EventLent { bytes: EVENT_PAYLOAD, ..EventLent::default() });
    assert_eq!(fields.kind, EVENT_KIND_PACKET_ACCEPTED);
    // SAFETY: the event fills the `packet_accepted` member of the union.
    let detail = unsafe { fields.detail.packet_accepted };
    check(&detail.transfer);
    assert_eq!((detail.packet_number, detail.end_of_transfer), (EVENT_PACKET.get(), true));
    assert_eq!((detail.payload.bytes, detail.payload.length), (EVENT_PAYLOAD.as_ptr(), EVENT_PAYLOAD.len()));
    let empty = event_fields(accepted, EVENT_VERSION, u32::MAX, EventLent::default());
    // SAFETY: as above.
    assert!(unsafe { empty.detail.packet_accepted }.payload.bytes.is_null(), "an empty payload lends no pointer");
    let writable =
        Event::TransferWritable { transfer, writable_packets: EVENT_LIMIT, next_packet_number: EVENT_PACKET };
    let fields = event_fields(writable, EVENT_VERSION, u32::MAX, EventLent::default());
    assert_eq!(fields.kind, EVENT_KIND_TRANSFER_WRITABLE);
    // SAFETY: the event fills the `transfer_writable` member of the union.
    let detail = unsafe { fields.detail.transfer_writable };
    check(&detail.transfer);
    assert_eq!((detail.writable_packets, detail.next_packet_number), (EVENT_LIMIT, EVENT_PACKET.get()));
    let ended = Event::TransferEnded { transfer, reason: EndReason::PeerKeyRevoked };
    let fields = event_fields(ended, EVENT_VERSION, u32::MAX, EventLent::default());
    assert_eq!(fields.kind, EVENT_KIND_TRANSFER_ENDED);
    // SAFETY: the event fills the `transfer_ended` member of the union.
    let detail = unsafe { fields.detail.transfer_ended };
    check(&detail.transfer);
    assert_eq!(detail.reason, EndReason::PeerKeyRevoked.value());
}

/// A number the host gave a bootstrapping code, and failed attempts with a short code.
const EVENT_CODE_ID: u32 = 6;
const EVENT_FAILURES: u32 = 2;

/// What the core lends with the events of the tests below.
const EVENT_LENT: EventLent<'static> = EventLent {
    bytes: EVENT_NAME,
    group_name: EVENT_GROUP_NAME,
    application_data_hash: EVENT_DATA_HASH,
    code_number: &EVENT_REFERENCE,
};

/// One event of each kind, with the size of the member of the union it fills.
fn an_event_of_each_kind() -> Vec<(Event, usize)> {
    use cpb::device::bootstrap_codes::CodeCloseReason;
    use cpb::device::events::PayloadPlace;
    use cpb::device::log::KeyReference;
    use cpb::device::short_code_device::WindowCloseReason;
    use cpb::device::short_code_records::ShortCodeFailures;
    use cpb::device::transfers::{Direction, EndReason, TransferId};
    let device = KeyReference::new(&EVENT_REFERENCE).unwrap();
    let transfer = TransferId { device, direction: Direction::Outgoing, transfer_number: EVENT_TRANSFER };
    let place = PayloadPlace::new(0, EVENT_NAME.len());
    let counts = ShortCodeFailures { failures: EVENT_FAILURES, in_a_row: EVENT_FAILURES };
    vec![
        (Event::SessionStarted, 0),
        (Event::Ready, 0),
        (Event::HostLost, 0),
        (Event::GroupClosed, 0),
        (Event::UpdateUnavailable, 0),
        (
            Event::GroupStateAccepted {
                epoch: EVENT_EPOCH,
                group_state_number: EVENT_GROUP_STATE_NUMBER,
                role: Role::Host,
                own_name: place,
                group_name: place,
                application_data_hash: place,
            },
            size_of::<EventGroupState>(),
        ),
        (
            Event::EpochChanged {
                epoch: EVENT_EPOCH,
                group_state_number: Some(EVENT_GROUP_STATE_NUMBER),
                role: Role::Member,
                own_name: place,
                group_name: place,
                application_data_hash: place,
            },
            size_of::<EventGroupState>(),
        ),
        (
            Event::GroupDisplayNames {
                epoch: EVENT_EPOCH,
                group_state_number: EVENT_GROUP_STATE_NUMBER,
                role: Role::Member,
                own_name: place,
                group_name: place,
                application_data_hash: place,
            },
            size_of::<EventGroupState>(),
        ),
        (
            Event::ConflictingGroupState {
                epoch: EVENT_EPOCH,
                group_state_number: EVENT_GROUP_STATE_NUMBER,
                role: Role::Member,
                own_name: place,
                group_name: place,
                application_data_hash: place,
            },
            size_of::<EventGroupState>(),
        ),
        (Event::PeerSessionStarted { device }, size_of::<EventDevice>()),
        (Event::PeerDisplayName { device, name: place }, size_of::<EventDevice>()),
        (Event::SuspensionChanged { device, suspended: true }, size_of::<EventDevice>()),
        (Event::KeyRevocationChanged { device, revoked: true }, size_of::<EventDevice>()),
        (Event::KeyDropped { device }, size_of::<EventDevice>()),
        (Event::CopiedKeyEvidence { device }, size_of::<EventDevice>()),
        (
            Event::TransferOpened {
                transfer,
                max_transfer_length: EVENT_LENGTH,
                receive_limit: EVENT_LIMIT,
                application_protocol: EVENT_PROTOCOL,
            },
            size_of::<EventTransferOpened>(),
        ),
        (
            Event::PacketAccepted { transfer, packet_number: EVENT_PACKET, end_of_transfer: true, payload: place },
            size_of::<EventPacketAccepted>(),
        ),
        (
            Event::TransferWritable { transfer, writable_packets: EVENT_LIMIT, next_packet_number: EVENT_PACKET },
            size_of::<EventTransferWritable>(),
        ),
        (Event::TransferEnded { transfer, reason: EndReason::PeerKeyRevoked }, size_of::<EventTransferEnded>()),
        (Event::Bootstrapped { device, code_number: device }, size_of::<EventBootstrapping>()),
        (Event::AdmissionRequestHeld { device, code_number: device, name: place }, size_of::<EventBootstrapping>()),
        (
            Event::BootstrappingCodeClosed {
                device,
                code_number: device,
                code_id: EVENT_CODE_ID,
                reason: CodeCloseReason::Revoked,
            },
            size_of::<EventBootstrapping>(),
        ),
        (Event::ShortCodeAttemptFailed { counts }, size_of::<EventShortCode>()),
        (Event::ShortCodeWindowClosed { counts, reason: WindowCloseReason::TimePassed }, size_of::<EventShortCode>()),
        (Event::Stopped { reason: StopReason::BootCountExhausted }, size_of::<EventStopped>()),
    ]
}

#[test]
fn an_event_is_written_whole_with_zeros_in_every_byte_its_member_leaves() {
    let detail_start = core::mem::offset_of!(EventFields, detail);
    for (event, member_size) in an_event_of_each_kind() {
        let (_, bytes) = event_written(event, EVENT_VERSION, u32::MAX, EVENT_LENT);
        let beyond = detail_start.checked_add(member_size).unwrap();
        assert!(bytes[beyond..].iter().all(|byte| *byte == 0), "the detail of {event:?} is zero past its member");
    }
}

/// The library takes a kind of event it does not know for one without detail. So every kind the header
/// names has its event here, and each event that has a detail is written with it.
#[test]
fn an_event_of_every_kind_the_header_names_is_written_with_its_detail() {
    use std::collections::BTreeSet;
    // `CPB_EVENT_NAME = value,`; the line that ends the enumeration gives no number.
    let named: BTreeSet<u32> = crate::tests::HEADER
        .lines()
        .filter_map(|line| {
            let (_, value) = line.trim().strip_prefix("CPB_EVENT_")?.split_once(" = ")?;
            value.trim_end_matches(',').parse().ok()
        })
        .collect();
    let detail_start = core::mem::offset_of!(EventFields, detail);
    let mut written = BTreeSet::new();
    for (event, member_size) in an_event_of_each_kind() {
        let (fields, bytes) = event_written(event, EVENT_VERSION, u32::MAX, EVENT_LENT);
        assert_eq!(fields.kind, event.kind());
        assert!(written.insert(fields.kind), "{event:?} is the one event of its kind here");
        let member = &bytes[detail_start..detail_start.checked_add(member_size).unwrap()];
        assert_eq!(member.iter().any(|byte| *byte != 0), member_size != 0, "the detail of {event:?}");
    }
    assert_eq!(written, named);
}

/// A store number, a record index and a request number of the test.
const WRITTEN_STORE_ID: u32 = 5;
const WRITTEN_RECORD_INDEX: u32 = 2;
const WRITTEN_REQUEST_ID: u32 = 4;

#[test]
fn the_other_structures_are_written_whole_with_zeros_in_their_padding() {
    use cpb::codec::MessageKind;
    use cpb::device::StorePart;
    use cpb::device::log::LogRecord;
    use cpb::device::names::StoreOperation;
    use cpb::device::session::SignatureRequest;
    let part = StorePart {
        store_id: WRITTEN_STORE_ID,
        operation: StoreOperation::Write,
        secret: true,
        record_version: 1,
        record_kind: RecordKind::DeviceKey,
        record_index: WRITTEN_RECORD_INDEX,
        record_length: EVENT_PAYLOAD.len().try_into().unwrap(),
        offset: 0,
        part: EVENT_PAYLOAD,
    };
    // SAFETY: the check gives a structure of the test, aligned and of its whole size.
    let (store, _) = written_whole(|out| unsafe { write_store(out, &part, u32::MAX) });
    assert_eq!((store.store_id, store.record_index, store.secret), (WRITTEN_STORE_ID, WRITTEN_RECORD_INDEX, true));
    let record = LogRecord::default();
    // SAFETY: as above.
    let (written, _) = written_whole(|out| unsafe { write_log_record(out, &record, u32::MAX) });
    assert_eq!(written.struct_size, u32::MAX);
    let request = SignatureRequest {
        request_id: WRITTEN_REQUEST_ID,
        cipher_suite: first_suite(),
        signing_key: 0,
        public_key: EVENT_REFERENCE.as_slice(),
        message_kind: MessageKind::GroupState,
        purpose: c"a purpose",
        signed_content: EVENT_PAYLOAD,
    };
    // SAFETY: as above.
    let (written, _) = written_whole(|out| unsafe { crate::session_api::write_request(out, &request, u32::MAX) });
    assert_eq!(written.request_id, WRITTEN_REQUEST_ID);
    // A deletion lends no bytes: a null pointer and a length of zero.
    let deletion = StorePart { operation: StoreOperation::Delete, record_length: 0, part: &[], ..part };
    // SAFETY: as above.
    let (store, _) = written_whole(|out| unsafe { write_store(out, &deletion, u32::MAX) });
    assert_eq!((store.operation, store.record_length), (StoreOperation::Delete.value(), 0));
    assert!(store.part.bytes.is_null() && store.part.length == 0);
    // The state of a core, through the interface: the call reads the core only, so it gives the
    // same structure twice.
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let struct_size = u32::try_from(size_of::<CoreStateFields>()).unwrap();
    let (state, _) = written_whole(|out: *mut CoreStateFields| {
        // SAFETY: a live core and a structure of the test, whose size the test sets first.
        unsafe {
            (&raw mut (*out).struct_size).write(struct_size);
            assert_eq!(cpb_core_get_state(handle, out), Status::Ok.value());
        }
    });
    assert_eq!(state.role, Role::Outside.value());
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

/// A copy of `value` whose bytes from `from` to `to` were never written.
fn unwritten_between<T>(value: &T, from: usize, to: usize) -> MaybeUninit<T> {
    let mut copy = MaybeUninit::<T>::uninit();
    // SAFETY: a structure of the test of the size of `T`; the bytes from `from` to `to`, inside
    // it, are written as uninitialized, as memory a C caller never wrote.
    unsafe {
        copy.as_mut_ptr().copy_from_nonoverlapping(value, 1);
        let bytes = copy.as_mut_ptr().cast::<MaybeUninit<u8>>();
        for at in from..to {
            bytes.add(at).write(MaybeUninit::uninit());
        }
    }
    copy
}

/// The bytes of a transport address of the test.
const UNWRITTEN_ADDRESS: &[u8] = b"udp 192.0.2.7:4000";

#[test]
fn a_reference_an_address_and_a_record_are_read_only_up_to_their_length() {
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    let used_hash = first_suite().lengths().hash;
    let mut reference = KeyReferenceFields { length: 0, bytes: [0; cpb::device::log::MAX_HASH_LENGTH] };
    reference.length = u8::try_from(used_hash).unwrap();
    let mut address = TransportAddressFields { length: 0, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
    address.bytes[..UNWRITTEN_ADDRESS.len()].copy_from_slice(UNWRITTEN_ADDRESS);
    address.length = u8::try_from(UNWRITTEN_ADDRESS.len()).unwrap();
    let bytes_at = core::mem::offset_of!(KeyReferenceFields, bytes);
    let partial_reference =
        unwritten_between(&reference, bytes_at.checked_add(used_hash).unwrap(), size_of::<KeyReferenceFields>());
    let address_bytes_at = core::mem::offset_of!(TransportAddressFields, bytes);
    let address_used_end = address_bytes_at.checked_add(UNWRITTEN_ADDRESS.len()).unwrap();
    let partial_address = unwritten_between(&address, address_used_end, size_of::<TransportAddressFields>());
    let message = [0_u8; 1];
    let message_length = u64::try_from(message.len()).unwrap();
    // Each call gives the same answer for a structure written whole and for one written only up to
    // its length; under Miri, a read of a byte past it would be found.
    let (mut found, mut last_received) = (address, 0);
    let answers = [&raw const reference, partial_reference.as_ptr()].map(|device| {
        // SAFETY: a live core and structures of the test.
        let address = unsafe { cpb_core_get_peer_address(handle, device, 0, &raw mut found, &raw mut last_received) };
        // SAFETY: as above.
        let forgotten = unsafe { cpb_core_forget_transfers(handle, device, 0) };
        (address, forgotten)
    });
    assert_eq!(answers[0], answers[1]);
    assert_ne!(answers[0].1, Status::InvalidArgument.value(), "the reference is read");
    let received = [&raw const address, partial_address.as_ptr()].map(|from| {
        // SAFETY: a live core, a structure and bytes of the test.
        unsafe { cpb_core_receive(handle, START_TIME, from, message_length, 0, message.as_ptr(), message.len()) }
    });
    assert_eq!(received[0], received[1]);
    assert_ne!(received[0], Status::InvalidArgument.value(), "the address is read");
    // A record the library filled, and the same with its key reference written only up to its
    // length, none here.
    // SAFETY: a live core; the store names no record.
    let status = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
    assert_eq!(status, Status::InvalidArgument.value());
    let record = last_error(handle);
    assert_eq!(record.device.length, 0);
    let device_at = core::mem::offset_of!(LogRecordFields, device);
    let device_end = device_at.checked_add(size_of::<KeyReferenceFields>()).unwrap();
    let partial_record = unwritten_between(&record, core::mem::offset_of!(LogRecordFields, device.bytes), device_end);
    assert_eq!(describe_at(partial_record.as_ptr()), describe(&record));
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn no_length_or_size_passes_the_largest_object_of_the_platform() {
    use cpb::device::config::{ByteAreas, MAX_OBJECT_SIZE, MemoryPlan};
    /// A record, the length of its description and the description. The text lies behind the other
    /// two, so that a capacity claimed past its end reaches neither.
    #[repr(C)]
    struct Described {
        record: LogRecordFields,
        length: usize,
        text: [c_char; DESCRIPTION_CAPACITY],
    }
    let plan = |bytes| MemoryPlan {
        store_slots: 0,
        event_slots: 0,
        log_slots: 0,
        peer_slots: 0,
        address_slots: 0,
        copied_slots: 0,
        taken_session_slots: 0,
        transfer_slots: 0,
        queue_slots: 0,
        code_slots: 0,
        exchange_slots: 0,
        request_slots: 0,
        areas: ByteAreas { evidence: bytes, ..ByteAreas::default() },
    };
    assert_eq!(plan(MAX_OBJECT_SIZE).layout(0).map(|layout| layout.size), Ok(MAX_OBJECT_SIZE));
    let past = MAX_OBJECT_SIZE.checked_add(1).unwrap();
    assert_eq!(plan(past).layout(0).err().map(|failure| failure.status), Some(Status::InvalidArgument));

    let suites = suite_values();
    let config = config(&suites, KeyLocation::External);
    let size = memory_size(&config).unwrap();
    let mut memory = Memory::new(size);
    let mut handle = null_mut();
    for claimed in [past, usize::MAX] {
        // SAFETY: the memory has `size` bytes; a larger size claimed is refused before it is used.
        let status = unsafe { cpb_core_init(&raw mut handle, memory.start(), claimed, &raw const config) };
        assert_eq!(status, Status::InvalidArgument.value());
    }
    drop(memory);

    let (memory, handle) = make_core(&config);
    let entropy = [0_u8; 1];
    // SAFETY: a live core; the length claimed is past any object and refused before it is used.
    assert_eq!(unsafe { cpb_core_add_entropy(handle, entropy.as_ptr(), usize::MAX) }, Status::InvalidArgument.value());
    // SAFETY: a live core; the store names no record.
    let status = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
    assert_eq!(status, Status::InvalidArgument.value());
    let mut described =
        Described { record: last_error(handle), length: 0, text: [c_char::default(); DESCRIPTION_CAPACITY] };
    let (record, text, length) =
        (&raw const described.record, (&raw mut described.text).cast(), &raw mut described.length);
    // SAFETY: a record the library filled; the capacity claimed is past the buffer, of which the
    // library writes only the bytes of the description.
    let status = unsafe { cpb_describe_log_record(record, text, usize::MAX, length) };
    assert_eq!(status, Status::Ok.value());
    // SAFETY: the library wrote a NUL-terminated text into the buffer.
    assert_eq!(unsafe { CStr::from_ptr(described.text.as_ptr()) }.to_str().unwrap(), describe(&described.record));
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    drop(memory);
}

#[test]
fn the_memory_of_a_core_and_the_buffers_for_what_it_gives_need_no_byte_written_before() {
    let suites = suite_values();
    let config = config(&suites, KeyLocation::External);
    let size = memory_size(&config).unwrap();
    let mut memory = vec![MaybeUninit::<Block>::uninit(); size.div_ceil(MEMORY_ALIGNMENT)];
    let start: *mut c_void = memory.as_mut_ptr().cast();
    let mut handle = null_mut();
    // SAFETY: the memory is aligned, has `size` bytes and outlives the core.
    let status = unsafe { cpb_core_init(&raw mut handle, start, size, &raw const config) };
    assert_eq!(status, Status::Ok.value());

    let key = set_external_key(handle);
    let mut given = vec![MaybeUninit::<u8>::uninit(); key.len()];
    let mut length = 0;
    // SAFETY: a live core, a buffer of the key's length.
    let status = unsafe { cpb_core_get_device_key(handle, given.as_mut_ptr().cast(), given.len(), &raw mut length) };
    assert_eq!((status, length), (Status::Ok.value(), key.len()));
    // SAFETY: the library wrote every byte of the buffer.
    let given: Vec<u8> = given.iter().map(|byte| unsafe { byte.assume_init() }).collect();
    assert_eq!(given, key);

    // SAFETY: a live core; the store names no record.
    let status = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
    assert_eq!(status, Status::InvalidArgument.value());
    let record = last_error(handle);
    let mut text = [MaybeUninit::<c_char>::uninit(); DESCRIPTION_CAPACITY];
    // SAFETY: a record the library filled, a buffer of the test of the capacity given.
    let status =
        unsafe { cpb_describe_log_record(&raw const record, text.as_mut_ptr().cast(), text.len(), &raw mut length) };
    assert_eq!(status, Status::Ok.value());
    // SAFETY: the library wrote a NUL-terminated text into the buffer.
    let described = unsafe { CStr::from_ptr(text.as_ptr().cast()) };
    assert_eq!((described.to_str().unwrap(), described.count_bytes()), (describe(&record).as_str(), length));

    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    // SAFETY: the wipe wrote every byte of the `size` bytes given.
    let wiped = unsafe { core::slice::from_raw_parts(start.cast::<u8>(), size) };
    assert!(wiped[size_of_val(&WIPED_MARK)..].iter().all(|byte| *byte == 0));
}
