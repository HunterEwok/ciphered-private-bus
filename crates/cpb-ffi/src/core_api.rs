// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the life of a core (`api.md` 2.2, 2.5, 3, 5.2, 5.5, 9).
//!
//! # Memory
//!
//! The memory the application gives to `cpb_core_init` holds a `CoreObject` at its start, then
//! the core, then the tables of the core, each at the offset that
//! [`cpb::device::config::MemoryPlan::layout`] gives. The handle `cpb_core *` is the address of that memory. Every table entry is written with
//! its empty value before the core takes the table, so that no entry is ever read uninitialized.
//!
//! # The mark after the wipe
//!
//! The first field of the object, `mark`, is a `uint32_t` at offset 0 of the memory: four bytes,
//! the only state field the wipe leaves. A live core has [`LIVE_MARK`]; after `cpb_core_wipe` every
//! other byte of the memory is zero and the mark is [`WIPED_MARK`], by which every later call
//! returns `CPB_STATUS_WRONG_STATE` (`api.md` 3.4). Any other value is not a core and gives
//! `CPB_STATUS_INVALID_ARGUMENT`.

use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;

use cpb::codec::{CipherSuite, Number};
use cpb::device::config::{Config, Limits, MAX_CONFIGURED_SUITES, MAX_OBJECT_SIZE};
use cpb::device::events::Event;
use cpb::device::failure::{Failure, SECTION_ARGUMENTS, SECTION_STRUCTURE_SIZES};
use cpb::device::group::ApplicationDataHash;
use cpb::device::log::{KeyReference, LogRecord, MAX_HASH_LENGTH};

use crate::fields::{given_reference, lent, write_fields};
use crate::spans::{Span, outputs_overlap};
use cpb::device::names::{DiagnosticsMode, KeyLocation, LogLevel, RecordKind, Role, Rule};
use cpb::device::short_code_records::ShortCodeFailures;
use cpb::device::transfers::TransferId;
use cpb::device::{Core, CoreState, StorePart, Tables};
use cpb::status::Status;

/// `CPB_MEMORY_ALIGNMENT`: the alignment of the memory of an object.
pub const MEMORY_ALIGNMENT: usize = 16;

/// The mark of a live core: the bytes "CPB1".
pub const LIVE_MARK: u32 = 0x4350_4231;

/// The mark a wiped core leaves: the bytes "WIPE".
pub const WIPED_MARK: u32 = 0x5749_5045;

/// The offset of the mark in the memory of a core.
pub const MARK_OFFSET: usize = 0;

/// `cpb_core`: the handle of a core, the address of its memory. It has no fields of its own.
#[derive(Debug)]
#[repr(C)]
pub struct CoreHandle {
    _opaque: [u8; 0],
}

/// The structure at the start of the memory of a core. The core itself lies behind it, at the first
/// address of its alignment ([`core_of`]): the states of the ciphers it holds may need a larger
/// alignment than `CPB_MEMORY_ALIGNMENT` gives the memory.
#[derive(Debug)]
#[repr(C)]
struct CoreObject {
    mark: u32,
    memory_length: usize,
}

/// The bytes from the start of the memory within which the object and its core lie, wherever the
/// memory begins.
const OBJECT_ROOM: usize = size_of::<CoreObject>() + (align_of::<Core<'static>>() - 1) + size_of::<Core<'static>>();

const _: () = assert!(align_of::<CoreObject>() <= MEMORY_ALIGNMENT, "the object fits the alignment of the memory");
const _: () = assert!(core::mem::offset_of!(CoreObject, mark) == MARK_OFFSET, "the mark is the first field");

/// The place of the core of `object`, within [`OBJECT_ROOM`] bytes from the start of its memory.
fn core_of(object: *mut CoreObject) -> *mut Core<'static> {
    let behind = object.wrapping_add(1).cast::<u8>();
    behind.wrapping_add(behind.align_offset(align_of::<Core<'static>>())).cast()
}

/// `cpb_core_limits`, field for field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct CoreLimits {
    /// `max_peers`.
    pub max_peers: u32,
    /// `max_open_transfers`.
    pub max_open_transfers: u32,
    /// `max_queued_packets`.
    pub max_queued_packets: u32,
    /// `receive_window`.
    pub receive_window: u32,
    /// `max_hosted_members`.
    pub max_hosted_members: u32,
    /// `kept_owner_key_updates`.
    pub kept_owner_key_updates: u32,
    /// `max_hosted_epochs`.
    pub max_hosted_epochs: u32,
    /// `max_admission_requests`.
    pub max_admission_requests: u32,
    /// `max_bootstrapping_codes`.
    pub max_bootstrapping_codes: u32,
    /// `max_copied_keys`.
    pub max_copied_keys: u32,
    /// `max_message_part`.
    pub max_message_part: u32,
    /// `max_queued_outputs`.
    pub max_queued_outputs: u32,
    /// `max_log_records`.
    pub max_log_records: u32,
    /// `max_addresses_per_peer`.
    pub max_addresses_per_peer: u32,
}

/// `cpb_core_config` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CoreConfig {
    /// `struct_size`.
    pub struct_size: u32,
    /// `cipher_suites`.
    pub cipher_suites: *const u32,
    /// `cipher_suite_count`.
    pub cipher_suite_count: u32,
    /// `limits`.
    pub limits: CoreLimits,
    /// `device_key_location`.
    pub device_key_location: u32,
    /// `default_receive_limit`.
    pub default_receive_limit: u32,
}

/// `cpb_bytes`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct LentBytes {
    /// `bytes`, null when `length` is 0.
    pub bytes: *const u8,
    /// `length`.
    pub length: usize,
}

/// `cpb_store` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Store {
    /// `struct_size`.
    pub struct_size: u32,
    /// `store_id`.
    pub store_id: u32,
    /// `operation`.
    pub operation: u32,
    /// `secret`.
    pub secret: bool,
    /// `record_version`.
    pub record_version: u16,
    /// `record_kind`.
    pub record_kind: u32,
    /// `record_index`.
    pub record_index: u32,
    /// `record_length`.
    pub record_length: u64,
    /// `offset`.
    pub offset: u64,
    /// `part`.
    pub part: LentBytes,
}

/// `cpb_key_reference`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct KeyReferenceFields {
    /// `length`.
    pub length: u8,
    /// `bytes`.
    pub bytes: [u8; MAX_HASH_LENGTH],
}

impl From<&KeyReference> for KeyReferenceFields {
    fn from(reference: &KeyReference) -> Self {
        Self { length: reference.length(), bytes: *reference.padded_bytes() }
    }
}

/// `cpb_application_data_hash`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ApplicationDataHashFields {
    /// `length`.
    pub length: u8,
    /// `bytes`.
    pub bytes: [u8; MAX_HASH_LENGTH],
}

impl From<&ApplicationDataHash> for ApplicationDataHashFields {
    fn from(hash: &ApplicationDataHash) -> Self {
        Self { length: hash.length(), bytes: *hash.padded_bytes() }
    }
}

/// `cpb_log_record` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct LogRecordFields {
    /// `struct_size`.
    pub struct_size: u32,
    /// `level`.
    pub level: u32,
    /// `status`.
    pub status: u32,
    /// `check`.
    pub check: u32,
    /// `section`.
    pub section: *const c_char,
    /// `message_kind`.
    pub message_kind: u32,
    /// `packet_kind`.
    pub packet_kind: u32,
    /// `device`.
    pub device: KeyReferenceFields,
    /// `transfer_number`.
    pub transfer_number: u32,
    /// `packet_number`.
    pub packet_number: u32,
    /// `underlying_code`.
    pub underlying_code: i32,
    /// `source_location`.
    pub source_location: *const c_char,
    /// `dropped_before`.
    pub dropped_before: u32,
    /// `time`.
    pub time: u64,
    /// `diagnostics`.
    pub diagnostics: u32,
}

/// `cpb_core_state` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CoreStateFields {
    /// `struct_size`.
    pub struct_size: u32,
    /// `role`.
    pub role: u32,
    /// `stop_reason`.
    pub stop_reason: u32,
    /// `cipher_suite`, 0 without a group.
    pub cipher_suite: u32,
    /// `epoch`.
    pub epoch: u16,
    /// `group_state_number`.
    pub group_state_number: u32,
    /// `host_number`.
    pub host_number: u32,
    /// `boot_count`.
    pub boot_count: u32,
    /// `ready`.
    pub ready: bool,
    /// `suspended`.
    pub suspended: bool,
    /// `waits_for_owner_key_updates`.
    pub waits_for_owner_key_updates: bool,
    /// `device`.
    pub device: KeyReferenceFields,
    /// `state_version`.
    pub state_version: u64,
    /// `peer_count`.
    pub peer_count: u32,
    /// `application_data_hash`.
    pub application_data_hash: ApplicationDataHashFields,
}

/// `cpb_transport_address`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct TransportAddressFields {
    /// `length`.
    pub length: u8,
    /// `bytes`.
    pub bytes: [u8; MAX_TRANSPORT_ADDRESS_LENGTH],
}

/// `CPB_MAX_TRANSPORT_ADDRESS_LENGTH`.
pub const MAX_TRANSPORT_ADDRESS_LENGTH: usize = 64;

/// How the interface writes a number there may not be: 0 is none (`api.md` 5.3).
pub(crate) fn number_or_zero(number: Option<Number>) -> u32 {
    number.map_or(0, Number::get)
}

/// `cpb_transfer`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct TransferFields {
    /// `peer`.
    pub peer: KeyReferenceFields,
    /// `direction`.
    pub direction: u32,
    /// `transfer_number`.
    pub transfer_number: u32,
}

impl From<&TransferId> for TransferFields {
    fn from(transfer: &TransferId) -> Self {
        Self {
            peer: KeyReferenceFields::from(&transfer.device),
            direction: transfer.direction.value(),
            transfer_number: transfer.transfer_number.get(),
        }
    }
}

/// `cpb_event_transfer_opened`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventTransferOpened {
    /// `transfer`.
    pub transfer: TransferFields,
    /// `max_transfer_length`.
    pub max_transfer_length: u32,
    /// `receive_limit`.
    pub receive_limit: u32,
    /// `application_protocol`.
    pub application_protocol: u16,
}

/// `cpb_event_packet_accepted`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventPacketAccepted {
    /// `transfer`.
    pub transfer: TransferFields,
    /// `packet_number`.
    pub packet_number: u32,
    /// `end_of_transfer`.
    pub end_of_transfer: bool,
    /// `payload`.
    pub payload: LentBytes,
}

/// `cpb_event_transfer_writable`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventTransferWritable {
    /// `transfer`.
    pub transfer: TransferFields,
    /// `writable_packets`.
    pub writable_packets: u32,
    /// `next_packet_number`.
    pub next_packet_number: u32,
}

/// `cpb_event_transfer_ended`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventTransferEnded {
    /// `transfer`.
    pub transfer: TransferFields,
    /// `reason`.
    pub reason: u32,
}

/// `cpb_event_group_state`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventGroupState {
    /// `epoch`.
    pub epoch: u16,
    /// `group_state_number`.
    pub group_state_number: u32,
    /// `role`.
    pub role: u32,
    /// `own_display_name`.
    pub own_display_name: LentBytes,
    /// `group_display_name`.
    pub group_display_name: LentBytes,
    /// `application_data_hash`.
    pub application_data_hash: LentBytes,
}

/// `cpb_event_device`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventDevice {
    /// `device`.
    pub device: KeyReferenceFields,
    /// `display_name`.
    pub display_name: LentBytes,
    /// `suspended`.
    pub suspended: bool,
}

/// `cpb_event_stopped`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventStopped {
    /// `reason`.
    pub reason: u32,
}

/// `cpb_event_bootstrapping`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventBootstrapping {
    /// `device`.
    pub device: KeyReferenceFields,
    /// `code_number`.
    pub code_number: LentBytes,
    /// `proposed_display_name`.
    pub proposed_display_name: LentBytes,
    /// `code_id`.
    pub code_id: u32,
    /// `close_reason`.
    pub close_reason: u32,
}

/// `cpb_event_short_code`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventShortCode {
    /// `failures`.
    pub failures: u32,
    /// `failures_in_a_row`.
    pub failures_in_a_row: u32,
    /// `close_reason`.
    pub close_reason: u32,
}

/// `cpb_event_detail`: the member the kind of the event names.
#[derive(Clone, Copy)]
#[repr(C)]
pub union EventDetail {
    /// `transfer_opened`.
    pub transfer_opened: EventTransferOpened,
    /// `packet_accepted`.
    pub packet_accepted: EventPacketAccepted,
    /// `transfer_writable`.
    pub transfer_writable: EventTransferWritable,
    /// `transfer_ended`.
    pub transfer_ended: EventTransferEnded,
    /// `group_state`.
    pub group_state: EventGroupState,
    /// `device`.
    pub device: EventDevice,
    /// `stopped`.
    pub stopped: EventStopped,
    /// `bootstrapping`.
    pub bootstrapping: EventBootstrapping,
    /// `short_code`.
    pub short_code: EventShortCode,
}

impl core::fmt::Debug for EventDetail {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("EventDetail")
    }
}

/// `cpb_event` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EventFields {
    /// `struct_size`.
    pub struct_size: u32,
    /// `kind`.
    pub kind: u32,
    /// `state_version`.
    pub state_version: u64,
    /// `detail`.
    pub detail: EventDetail,
}

/// Where a failure of an argument at the boundary is found, for its log record.
pub(crate) const fn boundary(status: Status, location: &'static CStr) -> Failure {
    Failure::new(status, SECTION_ARGUMENTS, location)
}

/// Where a failure of the `struct_size` of a structure is found, for its log record.
pub(crate) const fn structure_size(status: Status, location: &'static CStr) -> Failure {
    Failure::new(status, SECTION_STRUCTURE_SIZES, location)
}

/// The place in a file of this crate, as `cpb` names its own: the name of the file and the line.
macro_rules! here {
    () => {
        const {
            const PLACE: &[u8] = cpb::device::failure::without_folders(concat!(file!(), ":", line!(), "\0").as_bytes());
            const TEXT: [u8; PLACE.len()] = cpb::device::failure::copy_of(PLACE);
            match ::core::ffi::CStr::from_bytes_with_nul(&TEXT) {
                Ok(text) => text,
                Err(_) => c"",
            }
        }
    };
}
pub(crate) use here;

/// The bytes of a pointer and a length the caller gives: null only with length 0, and none of them
/// in `memory`, that of the core the call is made on, where a call that changes the core may change
/// them while they are read.
///
/// # Safety
///
/// `bytes` is null or points to `length` bytes that stay valid and unchanged during the call.
#[allow(unsafe_code, reason = "makes a slice of the bytes the caller passes")]
pub(crate) unsafe fn given_bytes<'a>(memory: Span, bytes: *const u8, length: usize) -> Result<&'a [u8], Status> {
    if bytes.is_null() {
        return if length == 0 { Ok(&[]) } else { Err(Status::InvalidArgument) };
    }
    // No object spans more bytes, so such a length is no argument.
    if length > MAX_OBJECT_SIZE || Span::bytes(bytes, length).overlaps(memory) {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: the caller keeps the contract above; a `u8` has no alignment to check.
    Ok(unsafe { core::slice::from_raw_parts(bytes, length) })
}

/// The `struct_size` of a structure the caller passes to be filled, checked to be at least the
/// size of the first minor version, `T`.
///
/// # Safety
///
/// `target` is null, or points to a structure of the header whose first field `struct_size` is
/// set and which has at least `struct_size` bytes.
#[allow(unsafe_code, reason = "reads the first field of a structure the caller passes")]
pub(crate) unsafe fn struct_size_of<T>(target: *mut T) -> Result<u32, Status> {
    if target.is_null() || !target.is_aligned() {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: not null and aligned for `T`, whose first field is a `uint32_t` in every version.
    let struct_size = unsafe { target.cast::<u32>().read() };
    if usize::try_from(struct_size).map_err(|_| Status::InvalidArgument)? < size_of::<T>() {
        return Err(Status::InvalidArgument);
    }
    Ok(struct_size)
}

/// Reads the configuration the caller passes and checks it.
///
/// # Safety
///
/// `config` is null, or points to a `cpb_core_config` whose `cipher_suites` points to
/// `cipher_suite_count` values.
#[allow(unsafe_code, reason = "reads the configuration the caller passes")]
unsafe fn read_config(config: *const CoreConfig) -> Result<Config, Failure> {
    let invalid = |location| boundary(Status::InvalidArgument, location);
    if config.is_null() || !config.is_aligned() {
        return Err(invalid(here!()));
    }
    // SAFETY: not null and aligned; its first field is a `uint32_t` in every version.
    let struct_size = unsafe { config.cast::<u32>().read() };
    let too_small = |location| structure_size(Status::InvalidArgument, location);
    if usize::try_from(struct_size).map_err(|_| too_small(here!()))? < size_of::<CoreConfig>() {
        return Err(too_small(here!()));
    }
    // SAFETY: the caller states by `struct_size` that the structure has at least these bytes.
    let given = unsafe { config.read() };
    let count = usize::try_from(given.cipher_suite_count).map_err(|_| invalid(here!()))?;
    if given.cipher_suites.is_null() && count != 0 || !given.cipher_suites.is_aligned() {
        return Err(invalid(here!()));
    }
    // No object spans more bytes than the values would.
    if count.checked_mul(size_of::<u32>()).is_none_or(|bytes| bytes > MAX_OBJECT_SIZE) {
        return Err(invalid(here!()));
    }
    let values: &[u32] = if count == 0 {
        &[]
    } else {
        // SAFETY: not null, aligned, and the caller gives `count` values there.
        unsafe { core::slice::from_raw_parts(given.cipher_suites, count) }
    };
    let mut suites = [CipherSuite::P256ChaCha20Poly1305Sha256; MAX_CONFIGURED_SUITES];
    for (position, value) in values.iter().enumerate() {
        let suite = u16::try_from(*value).ok().and_then(CipherSuite::from_value).ok_or_else(|| {
            Failure::new(Status::UnsupportedCipherSuite, cpb::device::failure::SECTION_SUITES, here!())
        })?;
        // More values than registered suites name one of them twice.
        *suites.get_mut(position).ok_or_else(|| invalid(here!()))? = suite;
    }
    let location = KeyLocation::from_value(given.device_key_location).ok_or_else(|| invalid(here!()))?;
    if location == KeyLocation::InLibrary && !cfg!(feature = "key-in-library") {
        return Err(Failure::new(Status::NotBuilt, cpb::device::failure::SECTION_START, here!()));
    }
    // The crate may give its limits more fields: one this file does not know keeps its default.
    let mut limits = Limits::default();
    limits.max_peers = given.limits.max_peers;
    limits.max_open_transfers = given.limits.max_open_transfers;
    limits.max_queued_packets = given.limits.max_queued_packets;
    limits.receive_window = given.limits.receive_window;
    limits.max_hosted_members = given.limits.max_hosted_members;
    limits.kept_owner_key_updates = given.limits.kept_owner_key_updates;
    limits.max_hosted_epochs = given.limits.max_hosted_epochs;
    limits.max_admission_requests = given.limits.max_admission_requests;
    limits.max_bootstrapping_codes = given.limits.max_bootstrapping_codes;
    limits.max_copied_keys = given.limits.max_copied_keys;
    limits.max_message_part = given.limits.max_message_part;
    limits.max_queued_outputs = given.limits.max_queued_outputs;
    limits.max_log_records = given.limits.max_log_records;
    limits.max_addresses_per_peer = given.limits.max_addresses_per_peer;
    Config::new(suites.get(..count).unwrap_or(&[]), limits, location, given.default_receive_limit)
}

/// The memory a configuration names: the structure and the cipher suites it points to. Nothing for
/// a pointer that [`read_config`] refuses, and only the structure if that is too small.
///
/// # Safety
///
/// As [`read_config`].
#[allow(unsafe_code, reason = "reads the configuration the caller passes")]
unsafe fn config_spans(config: *const CoreConfig) -> [Span; 2] {
    if config.is_null() || !config.is_aligned() {
        return [Span::NONE; 2];
    }
    // SAFETY: not null and aligned; its first field is a `uint32_t` in every version.
    let struct_size = unsafe { config.cast::<u32>().read() };
    if usize::try_from(struct_size).is_ok_and(|size| size < size_of::<CoreConfig>()) {
        return [Span::value(config), Span::NONE];
    }
    // SAFETY: the caller states by `struct_size` that the structure has at least these bytes; each
    // field is read by itself.
    let (suites, count) =
        unsafe { ((&raw const (*config).cipher_suites).read(), (&raw const (*config).cipher_suite_count).read()) };
    [Span::value(config), Span::values(suites, usize::try_from(count).unwrap_or(usize::MAX))]
}

/// `cpb_core_memory_size`: the memory a core with this configuration needs.
///
/// # Safety
///
/// `config` is null or points to a `cpb_core_config` as the header describes it; `size` is null
/// or points to a `size_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_memory_size(config: *const CoreConfig, size: *mut usize) -> u32 {
    if size.is_null() || !size.is_aligned() {
        return Status::InvalidArgument.value();
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    if outputs_overlap(&[Span::value(size.cast_const())], &unsafe { config_spans(config) }) {
        return Status::InvalidArgument.value();
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    let needed =
        unsafe { read_config(config) }.and_then(|config| config.plan()).and_then(|plan| plan.layout(OBJECT_ROOM));
    match needed {
        Ok(layout) => {
            // SAFETY: `size` is not null and aligned.
            unsafe { size.write(layout.size) };
            Status::Ok.value()
        }
        Err(failure) => failure.status.value(),
    }
}

/// Writes the empty value into each of `count` entries of type `T` at `offset` of `memory`, and
/// gives the table.
///
/// # Safety
///
/// `memory + offset` is aligned for `T`, and `count` entries of `T` from there lie inside the
/// memory, which no one else uses for the life of the core.
#[allow(unsafe_code, reason = "places a table of the core in the memory the caller gives")]
unsafe fn place_table<T: Default>(memory: *mut c_void, offset: usize, count: usize) -> &'static mut [T] {
    // The build fails for an entry that needs more than the alignment of the memory, at whose
    // multiples the layout places the tables.
    const { assert!(align_of::<T>() <= MEMORY_ALIGNMENT, "the alignment of the memory is enough for the entry") };
    // SAFETY: the caller states that `memory + offset` lies in the memory and is aligned for `T`.
    let first = unsafe { memory.byte_add(offset) }.cast::<MaybeUninit<T>>();
    // SAFETY: `count` entries from `first` lie in the memory, aligned, used by nothing else.
    let entries = unsafe { core::slice::from_raw_parts_mut(first, count) };
    for entry in entries.iter_mut() {
        entry.write(T::default());
    }
    // SAFETY: every entry was written above with a value of `T`.
    unsafe { core::slice::from_raw_parts_mut(first.cast::<T>(), count) }
}

/// `cpb_core_init`: makes a core in the memory the caller gives.
///
/// # Safety
///
/// `core` is null or points to a `cpb_core *`; `memory` is null or points to `memory_size` bytes
/// that the application keeps, and uses for nothing else, until it wipes the core; `config` is as
/// for [`cpb_core_memory_size`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it places the core in caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_init(
    core: *mut *mut CoreHandle,
    memory: *mut c_void,
    memory_size: usize,
    config: *const CoreConfig,
) -> u32 {
    if core.is_null() || !core.is_aligned() || memory.is_null() {
        return Status::InvalidArgument.value();
    }
    if memory.cast::<u8>().align_offset(MEMORY_ALIGNMENT) != 0 {
        return Status::MisalignedMemory.value();
    }
    // Neither the handle nor the configuration lies in the memory of the core, nor the handle in the
    // configuration.
    let outputs = [Span::value(core.cast_const()), Span::bytes(memory.cast_const(), memory_size)];
    // SAFETY: the caller keeps the contract of `# Safety`.
    if outputs_overlap(&outputs, &unsafe { config_spans(config) }) {
        return Status::InvalidArgument.value();
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    let config = match unsafe { read_config(config) } {
        Ok(config) => config,
        Err(failure) => return failure.status.value(),
    };
    let layout = match config.plan().and_then(|plan| plan.layout(OBJECT_ROOM)) {
        Ok(layout) => layout,
        Err(failure) => return failure.status.value(),
    };
    if memory_size < layout.size {
        return Status::MemoryTooSmall.value();
    }
    // The wipe erases the whole memory as one object, which spans no more bytes.
    if memory_size > MAX_OBJECT_SIZE {
        return Status::InvalidArgument.value();
    }
    // SAFETY: the memory is aligned to `MEMORY_ALIGNMENT`, which every entry's alignment divides,
    // and each table's offset is a multiple of its entry's alignment; the layout ends within
    // `memory_size`, so each table lies inside the memory, after the object and apart from the
    // others. The caller keeps the memory for the core alone until the wipe.
    let tables = unsafe {
        Tables {
            store: place_table(memory, layout.store.offset, layout.store.count),
            events: place_table(memory, layout.events.offset, layout.events.count),
            log: place_table(memory, layout.log.offset, layout.log.count),
            peers: place_table(memory, layout.peers.offset, layout.peers.count),
            addresses: place_table(memory, layout.addresses.offset, layout.addresses.count),
            copied: place_table(memory, layout.copied.offset, layout.copied.count),
            taken_sessions: place_table(memory, layout.taken_sessions.offset, layout.taken_sessions.count),
            transfers: place_table(memory, layout.transfers.offset, layout.transfers.count),
            queue: place_table(memory, layout.queue.offset, layout.queue.count),
            codes: place_table(memory, layout.codes.offset, layout.codes.count),
            exchanges: place_table(memory, layout.exchanges.offset, layout.exchanges.count),
            requests: place_table(memory, layout.requests.offset, layout.requests.count),
            bytes: place_table(memory, layout.bytes.offset, layout.bytes.count),
        }
    };
    let made = match Core::new(config, tables) {
        Ok(made) => made,
        Err(failure) => return failure.status.value(),
    };
    let object = memory.cast::<CoreObject>();
    // SAFETY: the object lies at the start of the memory, aligned, and its core behind it, aligned,
    // both before the first table.
    unsafe {
        object.write(CoreObject { mark: LIVE_MARK, memory_length: memory_size });
        core_of(object).write(made);
        core.write(memory.cast::<CoreHandle>());
    }
    Status::Ok.value()
}

/// The object of a live core, or the status a call on this handle gives.
///
/// # Safety
///
/// `handle` is null, or the memory of a core made by `cpb_core_init`, live or wiped.
#[allow(unsafe_code, reason = "reads the mark of the object behind a handle")]
unsafe fn live_object(handle: *const CoreHandle) -> Result<*mut CoreObject, Status> {
    let object = handle.cast::<CoreObject>().cast_mut();
    if object.is_null() || !object.is_aligned() {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: not null and aligned; the mark is a `u32` at the start of the memory of a core, live
    // or wiped, read without a reference to the rest of the object.
    let mark = unsafe { core::ptr::addr_of!((*object).mark).read() };
    match mark {
        LIVE_MARK => Ok(object),
        WIPED_MARK => Err(Status::WrongState),
        _ => Err(Status::InvalidArgument),
    }
}

/// The memory of the core behind `handle`, as long as `cpb_core_init` was told; none without a live
/// core, whose handle refuses the call by itself.
///
/// # Safety
///
/// As [`live_object`].
#[allow(unsafe_code, reason = "reads the length of the memory of the object behind a handle")]
pub(crate) unsafe fn memory_of(handle: *const CoreHandle) -> Span {
    // SAFETY: the caller keeps the contract of `# Safety`.
    match unsafe { live_object(handle) } {
        // SAFETY: a live object, whose length is read without a reference to the rest of it.
        Ok(object) => Span::bytes(object.cast_const(), unsafe { core::ptr::addr_of!((*object).memory_length).read() }),
        Err(_) => Span::NONE,
    }
}

/// Whether an output of a call on the core behind `handle` is given memory that the call uses
/// otherwise: another of its `outputs`, something it only reads (`read`), or the memory of the
/// core. Such a call is refused before it writes anything.
///
/// # Safety
///
/// As [`live_object`].
#[allow(unsafe_code, reason = "asks for the memory of the core behind a handle")]
pub(crate) unsafe fn outputs_given_twice(handle: *const CoreHandle, outputs: &[Span], read: &[Span]) -> bool {
    // SAFETY: the caller keeps the contract of `# Safety`.
    let memory = unsafe { memory_of(handle) };
    outputs_overlap(outputs, read) || outputs_overlap(outputs, &[memory])
}

/// Runs `work` on the core behind `handle` and gives its status as the header's value.
///
/// # Safety
///
/// As [`live_object`]; no other call uses the core meanwhile (`api.md` 2.4).
#[allow(unsafe_code, reason = "borrows the core behind a handle for one call")]
pub(crate) unsafe fn with_core(
    handle: *mut CoreHandle,
    work: impl FnOnce(&mut Core<'static>) -> Result<(), Status>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    match unsafe { live_object(handle) } {
        Ok(object) => {
            // SAFETY: a live object holds a core, and no other reference to it exists during the call.
            let core = unsafe { &mut *core_of(object) };
            #[cfg(test)]
            let answer = crate::stack_tests::watched(handle, || work(core));
            #[cfg(not(test))]
            let answer = work(core);
            answer.map_or_else(Status::value, |()| Status::Ok.value())
        }
        Err(status) => status.value(),
    }
}

/// The answer of a function of a part this build leaves out: `CPB_STATUS_NOT_BUILT` whatever the
/// arguments, as the functions this version of the library does not carry give it; a live core also
/// keeps `failure` for `cpb_core_last_error`.
///
/// # Safety
///
/// As [`with_core`].
#[allow(unsafe_code, reason = "uses the core behind a handle for one call")]
pub(crate) unsafe fn left_out(handle: *mut CoreHandle, now: Option<u64>, failure: Failure) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    match unsafe { live_object(handle) } {
        Ok(object) => {
            // SAFETY: a live object holds a core, and no other reference to it exists during the
            // call.
            let core = unsafe { &mut *core_of(object) };
            match now {
                Some(now) => core.refuse_at(now, failure),
                None => core.refuse(failure),
            }
            .value()
        }
        Err(_) => Status::NotBuilt.value(),
    }
}

/// Runs `work` on the core behind a handle the header passes as `const`.
///
/// # Safety
///
/// As [`with_core`].
#[allow(unsafe_code, reason = "borrows the core behind a handle for one call")]
pub(crate) unsafe fn with_core_read(
    handle: *const CoreHandle,
    work: impl FnOnce(&Core<'static>) -> Result<(), Status>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    match unsafe { live_object(handle) } {
        // SAFETY: a live object holds a core, and nothing changes it during the call.
        Ok(object) => work(unsafe { &*core_of(object) }).map_or_else(Status::value, |()| Status::Ok.value()),
        Err(status) => status.value(),
    }
}

/// `cpb_core_wipe`: overwrites with zeros everything the core holds in its memory, and leaves the
/// mark.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it erases the memory of the core")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_wipe(core: *mut CoreHandle) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    let object = match unsafe { live_object(core) } {
        Ok(object) => object,
        Err(status) => return status.value(),
    };
    // SAFETY: the object is live; the length is the one given to init, which the memory has.
    unsafe {
        let memory_length = core::ptr::addr_of!((*object).memory_length).read();
        // The core erases its keys, its records and its generators as it is dropped.
        core::ptr::drop_in_place(core_of(object));
        // The caller may never have written the bytes between the tables and after the last one.
        let memory = core::slice::from_raw_parts_mut(object.cast::<MaybeUninit<u8>>(), memory_length);
        cpb::device::erase_memory(memory);
        object.cast::<u32>().write(WIPED_MARK);
    }
    Status::Ok.value()
}

/// `cpb_core_set_diagnostics_mode`.
///
/// # Safety
///
/// As [`cpb_core_wipe`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_set_diagnostics_mode(core: *mut CoreHandle, mode: u32) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.set_diagnostics_mode(mode)) }
}

/// `cpb_core_add_entropy`.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `bytes` is null or points to `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_add_entropy(core: *mut CoreHandle, bytes: *const u8, length: usize) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| match given_bytes(memory, bytes, length) {
            Ok(bytes) => core.add_entropy(bytes),
            Err(status) => Err(core.refuse(boundary(status, here!()))),
        })
    }
}

/// `cpb_core_load_record`; `CPB_STATUS_NOT_BUILT` for a record of a host in a build without the
/// host.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `bytes` is null or points to `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_load_record(
    core: *mut CoreHandle,
    record_kind: u32,
    record_index: u32,
    record_length: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let kind = RecordKind::from_value(record_kind);
            if !cfg!(feature = "host") && kind.is_some_and(RecordKind::is_kept_by_host) {
                return Err(core.refuse(Failure::new(Status::NotBuilt, SECTION_BUILDS, here!())));
            }
            match given_bytes(memory, bytes, length) {
                Ok(bytes) => core.load_record(record_kind, record_index, record_length, offset, bytes),
                Err(status) => Err(core.refuse(boundary(status, here!()))),
            }
        })
    }
}

/// `api.md` 2.7: the parts a build may leave out.
const SECTION_BUILDS: &CStr = c"api 2.7";

/// `cpb_core_generate_device_key`; `CPB_STATUS_NOT_BUILT` in a build without private keys in the
/// library.
///
/// # Safety
///
/// As [`cpb_core_wipe`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_generate_device_key(core: *mut CoreHandle, cipher_suite: u32) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if cfg!(feature = "key-in-library") {
            with_core(core, |core| core.generate_device_key(cipher_suite))
        } else {
            left_out(core, None, Failure::new(Status::NotBuilt, cpb::device::failure::SECTION_START, here!()))
        }
    }
}

/// `cpb_core_set_external_device_key`.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `public_key` is null or points to `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_set_external_device_key(
    core: *mut CoreHandle,
    cipher_suite: u32,
    public_key: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| match given_bytes(memory, public_key, length) {
            Ok(public_key) => core.set_external_device_key(cipher_suite, public_key),
            Err(status) => Err(core.refuse(boundary(status, here!()))),
        })
    }
}

/// `cpb_core_get_device_key`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `buffer` is null or points to `capacity` writable bytes; `length` is null
/// or points to a `size_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_get_device_key(
    core: *const CoreHandle,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        // A wiped core answers WRONG_STATE whatever the other arguments (`api.md` 3.4).
        let outputs = [Span::bytes(buffer.cast_const(), capacity), Span::value(length.cast_const())];
        let given_twice = outputs_given_twice(core, &outputs, &[]);
        with_core_read(core, |core| {
            if length.is_null() || !length.is_aligned() || buffer.is_null() && capacity != 0 || given_twice {
                return Err(Status::InvalidArgument);
            }
            let key = core.device_public_key().ok_or(Status::WrongState)?;
            length.write(key.len());
            if capacity < key.len() {
                return Err(Status::BufferTooSmall);
            }
            // The caller may never have written the buffer: it is only written to.
            buffer.copy_from_nonoverlapping(key.as_ptr(), key.len());
            Ok(())
        })
    }
}

/// `cpb_core_start_session`.
///
/// # Safety
///
/// As [`cpb_core_wipe`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_start_session(core: *mut CoreHandle, now: u64) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.start_session(now)) }
}

/// Writes a part of a record into `out`, with the caller's `struct_size`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_store` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_store(out: *mut Store, part: &StorePart<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            Store {
                struct_size: struct_size,
                store_id: part.store_id,
                operation: part.operation.value(),
                secret: part.secret,
                record_version: part.record_version,
                record_kind: part.record_kind.value(),
                record_index: part.record_index,
                record_length: part.record_length,
                offset: part.offset,
                part: lent(part.part),
            }
        );
    }
}

/// `cpb_core_poll_store`: the bytes it lends stay valid until the next call into the core.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `store` is null or points to a `cpb_store` whose `struct_size` is set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_poll_store(core: *mut CoreHandle, store: *mut Store) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(store.cast_const())], &[]);
        with_core(core, |core| {
            if given_twice {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let struct_size = struct_size_of(store).map_err(|status| core.refuse(structure_size(status, here!())))?;
            let part = core.poll_store()?.ok_or(Status::Empty)?;
            write_store(store, &part, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_confirm_store`.
///
/// # Safety
///
/// As [`cpb_core_wipe`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_confirm_store(
    core: *mut CoreHandle,
    store_id: u32,
    result: u32,
    underlying_code: i32,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.confirm_store(store_id, result, underlying_code)) }
}

/// Bytes the core lends for an event: a display name or a payload in `bytes`, the group's display
/// name in `group_name`, the application data hash of a group state in `application_data_hash`, and the
/// number of a bootstrapping code in `code_number`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EventLent<'a> {
    /// The display name of the device or the payload the event names; the own display name for
    /// `CPB_EVENT_GROUP_STATE_ACCEPTED`, `CPB_EVENT_GROUP_DISPLAY_NAMES` and `CPB_EVENT_EPOCH_CHANGED`.
    pub(crate) bytes: &'a [u8],
    /// The group's display name, for `CPB_EVENT_GROUP_STATE_ACCEPTED`, `CPB_EVENT_GROUP_DISPLAY_NAMES`,
    /// `CPB_EVENT_EPOCH_CHANGED` and `CPB_EVENT_CONFLICTING_GROUP_STATE`.
    pub(crate) group_name: &'a [u8],
    /// The application data hash, for the same events.
    pub(crate) application_data_hash: &'a [u8],
    /// The code number, for the events of bootstrapping.
    pub(crate) code_number: &'a [u8],
}

/// Writes a transfer into `place`, field by field.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a `cpb_transfer`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_transfer(place: *mut TransferFields, transfer: &TransferId) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            place,
            TransferFields {
                peer: KeyReferenceFields::from(&transfer.device),
                direction: transfer.direction.value(),
                transfer_number: transfer.transfer_number.get(),
            }
        );
    }
}

/// Writes the group state of an event, with the names and the hash that the core lends, into `out`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_event_group_state`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_group_state(
    out: *mut EventGroupState,
    epoch: u16,
    group_state_number: u32,
    role: Role,
    lent_by_core: &EventLent<'_>,
) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            EventGroupState {
                epoch: epoch,
                group_state_number: group_state_number,
                role: role.value(),
                own_display_name: lent(lent_by_core.bytes),
                group_display_name: lent(lent_by_core.group_name),
                application_data_hash: lent(lent_by_core.application_data_hash),
            }
        );
    }
}

/// Writes the failures of the short code of this device and why its window closed into `out`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_event_short_code`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_short_code(out: *mut EventShortCode, counts: ShortCodeFailures, close_reason: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            EventShortCode {
                failures: counts.failures,
                failures_in_a_row: counts.in_a_row,
                close_reason: close_reason,
            }
        );
    }
}

/// Writes an event into `out`, with the caller's `struct_size`: zeros over the whole `cpb_event`,
/// then each field of the member its kind names, so that the padding of the member and the bytes
/// of the detail it leaves are zeros.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_event` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_event(
    out: *mut EventFields,
    event: &Event,
    state_version: u64,
    struct_size: u32,
    lent_by_core: EventLent<'_>,
) {
    let lent_bytes = lent_by_core.bytes;
    // SAFETY: the caller keeps the contract of `# Safety`; each member written lies inside `out`,
    // and it is the one the kind names.
    unsafe {
        write_fields!(out, EventFields { struct_size: struct_size, kind: event.kind(), state_version: state_version }
            then { detail });
        let detail = &raw mut (*out).detail;
        let about = |place: *mut EventDevice, device: &KeyReference, name: &[u8], suspended: bool| {
            write_fields!(
                place,
                EventDevice {
                    device: KeyReferenceFields::from(device),
                    display_name: lent(name),
                    suspended: suspended,
                }
            );
        };
        let bootstrapping = |place: *mut EventBootstrapping, device: &KeyReference, name: &[u8], closed: (u32, u32)| {
            write_fields!(
                place,
                EventBootstrapping {
                    device: KeyReferenceFields::from(device),
                    code_number: lent(lent_by_core.code_number),
                    proposed_display_name: lent(name),
                    code_id: closed.0,
                    close_reason: closed.1,
                }
            );
        };
        match event {
            Event::GroupStateAccepted { epoch, group_state_number, role, .. }
            | Event::GroupDisplayNames { epoch, group_state_number, role, .. }
            | Event::ConflictingGroupState { epoch, group_state_number, role, .. } => {
                let number = group_state_number.get();
                write_group_state(&raw mut (*detail).group_state, *epoch, number, *role, &lent_by_core);
            }
            Event::EpochChanged { epoch, group_state_number, role, .. } => {
                let number = number_or_zero(*group_state_number);
                write_group_state(&raw mut (*detail).group_state, *epoch, number, *role, &lent_by_core);
            }
            Event::PeerSessionStarted { device }
            | Event::KeyDropped { device }
            | Event::CopiedKeyEvidence { device } => about(&raw mut (*detail).device, device, &[], false),
            Event::PeerDisplayName { device, .. } => about(&raw mut (*detail).device, device, lent_bytes, false),
            Event::SuspensionChanged { device, suspended } => {
                about(&raw mut (*detail).device, device, &[], *suspended);
            }
            Event::KeyRevocationChanged { device, revoked } => about(&raw mut (*detail).device, device, &[], *revoked),
            Event::TransferOpened { transfer, max_transfer_length, receive_limit, application_protocol } => {
                let place = &raw mut (*detail).transfer_opened;
                write_fields!(place, EventTransferOpened {
                    max_transfer_length: *max_transfer_length,
                    receive_limit: *receive_limit,
                    application_protocol: *application_protocol,
                } then { transfer });
                write_transfer(&raw mut (*place).transfer, transfer);
            }
            Event::PacketAccepted { transfer, packet_number, end_of_transfer, payload: _ } => {
                let place = &raw mut (*detail).packet_accepted;
                write_fields!(place, EventPacketAccepted {
                    packet_number: packet_number.get(),
                    end_of_transfer: *end_of_transfer,
                    payload: lent(lent_bytes),
                } then { transfer });
                write_transfer(&raw mut (*place).transfer, transfer);
            }
            Event::TransferWritable { transfer, writable_packets, next_packet_number } => {
                let place = &raw mut (*detail).transfer_writable;
                write_fields!(place, EventTransferWritable {
                    writable_packets: *writable_packets,
                    next_packet_number: next_packet_number.get(),
                } then { transfer });
                write_transfer(&raw mut (*place).transfer, transfer);
            }
            Event::TransferEnded { transfer, reason } => {
                let place = &raw mut (*detail).transfer_ended;
                write_fields!(place, EventTransferEnded { reason: reason.value() } then { transfer });
                write_transfer(&raw mut (*place).transfer, transfer);
            }
            Event::Bootstrapped { device, .. } => {
                bootstrapping(&raw mut (*detail).bootstrapping, device, &[], (0, 0));
            }
            Event::AdmissionRequestHeld { device, .. } => {
                bootstrapping(&raw mut (*detail).bootstrapping, device, lent_bytes, (0, 0));
            }
            Event::BootstrappingCodeClosed { device, code_id, reason, .. } => {
                bootstrapping(&raw mut (*detail).bootstrapping, device, &[], (*code_id, reason.value()));
            }
            Event::ShortCodeAttemptFailed { counts } => write_short_code(&raw mut (*detail).short_code, *counts, 0),
            Event::ShortCodeWindowClosed { counts, reason } => {
                write_short_code(&raw mut (*detail).short_code, *counts, reason.value());
            }
            Event::Stopped { reason } => {
                write_fields!(&raw mut (*detail).stopped, EventStopped { reason: reason.value() });
            }
            // The kinds without a detail: the started session, the ready device, the lost host, the closed
            // group and the unavailable update. The crate may gain kinds of event: one whose detail is not
            // written here fails the test that writes an event of every kind the header names.
            _ => {}
        }
    }
}

/// `cpb_core_poll_event`.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `event` is null or points to a `cpb_event` whose `struct_size` is set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_poll_event(core: *mut CoreHandle, event: *mut EventFields) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(event.cast_const())], &[]);
        with_core(core, |core| {
            if given_twice {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let struct_size = struct_size_of(event).map_err(|status| core.refuse(structure_size(status, here!())))?;
            core.take_event()?;
            let (polled, state_version) = core.taken_event().ok_or(Status::Empty)?;
            // The name and the payload lie in the core until the next call into it, as every byte
            // it lends.
            let lent_by_core = match polled {
                Event::PeerDisplayName { name: place, .. } | Event::PacketAccepted { payload: place, .. } => {
                    EventLent { bytes: core.event_bytes(*place), ..EventLent::default() }
                }
                Event::AdmissionRequestHeld { name, .. } => EventLent {
                    bytes: core.event_bytes(*name),
                    code_number: core.event_code_number().as_bytes(),
                    ..EventLent::default()
                },
                Event::Bootstrapped { .. } | Event::BootstrappingCodeClosed { .. } => {
                    EventLent { code_number: core.event_code_number().as_bytes(), ..EventLent::default() }
                }
                Event::GroupStateAccepted { own_name, group_name, application_data_hash, .. }
                | Event::GroupDisplayNames { own_name, group_name, application_data_hash, .. }
                | Event::EpochChanged { own_name, group_name, application_data_hash, .. }
                | Event::ConflictingGroupState { own_name, group_name, application_data_hash, .. } => EventLent {
                    bytes: core.event_bytes(*own_name),
                    group_name: core.event_bytes(*group_name),
                    application_data_hash: core.event_bytes(*application_data_hash),
                    code_number: &[],
                },
                _ => EventLent::default(),
            };
            write_event(event, polled, state_version, struct_size, lent_by_core);
            Ok(())
        })
    }
}

/// Writes a log record into `out`, with the caller's `struct_size`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_log_record` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_log_record(out: *mut LogRecordFields, record: &LogRecord, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            LogRecordFields {
                struct_size: struct_size,
                level: record.level.value(),
                status: record.status.value(),
                check: record.rule.value(),
                section: record.section.as_ptr(),
                message_kind: record.message_kind,
                packet_kind: record.packet_kind,
                device: KeyReferenceFields::from(&record.device),
                transfer_number: number_or_zero(record.transfer_number),
                packet_number: number_or_zero(record.packet_number),
                underlying_code: record.underlying_code,
                source_location: record.source_location.as_ptr(),
                dropped_before: record.dropped_before,
                time: record.time,
                diagnostics: record.diagnostics.value(),
            }
        );
    }
}

/// `cpb_core_poll_log`.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `record` is null or points to a `cpb_log_record` whose `struct_size` is
/// set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_poll_log(core: *mut CoreHandle, record: *mut LogRecordFields) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(record.cast_const())], &[]);
        with_core(core, |core| {
            if given_twice {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let struct_size = struct_size_of(record).map_err(|status| core.refuse(structure_size(status, here!())))?;
            let polled = core.poll_log()?.ok_or(Status::Empty)?;
            write_log_record(record, &polled, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_last_error`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// As [`cpb_core_poll_log`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_last_error(core: *const CoreHandle, record: *mut LogRecordFields) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(record.cast_const())], &[]);
        with_core_read(core, |core| {
            if given_twice {
                return Err(Status::InvalidArgument);
            }
            let struct_size = struct_size_of(record)?;
            let last = core.last_error().ok_or(Status::Empty)?;
            write_log_record(record, last, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_get_state`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// As [`cpb_core_wipe`]; `state` is null or points to a `cpb_core_state` whose `struct_size` is
/// set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_get_state(core: *const CoreHandle, state: *mut CoreStateFields) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(state.cast_const())], &[]);
        with_core_read(core, |core| {
            if given_twice {
                return Err(Status::InvalidArgument);
            }
            let struct_size = struct_size_of(state)?;
            write_state(state, &core.state(), struct_size);
            Ok(())
        })
    }
}

/// Writes the state snapshot into `out`, with the caller's `struct_size`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_core_state` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_state(out: *mut CoreStateFields, snapshot: &CoreState, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            CoreStateFields {
                struct_size: struct_size,
                role: snapshot.role.value(),
                stop_reason: snapshot.stop_reason.value(),
                cipher_suite: snapshot.cipher_suite.map_or(0, |suite| u32::from(suite.value())),
                epoch: snapshot.epoch,
                group_state_number: number_or_zero(snapshot.group_state_number),
                host_number: number_or_zero(snapshot.host_number),
                boot_count: number_or_zero(snapshot.boot_count),
                ready: snapshot.ready,
                suspended: snapshot.suspended,
                waits_for_owner_key_updates: snapshot.waits_for_owner_key_updates,
                device: KeyReferenceFields::from(&snapshot.device),
                state_version: snapshot.state_version,
                peer_count: snapshot.peer_count,
                application_data_hash: ApplicationDataHashFields::from(&snapshot.application_data_hash),
            }
        );
    }
}

/// The static text behind a pointer of a log record, or none.
///
/// # Safety
///
/// `text` is null or a pointer the library put in a log record: static text that ends in a NUL.
#[allow(unsafe_code, reason = "reads the static text a log record points to")]
unsafe fn static_text(text: *const c_char) -> &'static CStr {
    if text.is_null() {
        return c"";
    }
    // SAFETY: the caller states that the pointer is one of the library's static texts.
    unsafe { CStr::from_ptr(text) }
}

/// `cpb_describe_log_record`: the description of a log record for people, as `api.md` 9.3 says.
/// Thread-safe. A record whose `diagnostics` is neither `CPB_DIAGNOSTICS_RELEASE` nor
/// `CPB_DIAGNOSTICS_DEBUG` gives `CPB_STATUS_INVALID_ARGUMENT`: a record holds the mode in force.
///
/// # Safety
///
/// `record` is null or points to a `cpb_log_record` that `cpb_core_poll_log` or
/// `cpb_core_last_error` filled; `text` is null or points to `capacity` writable bytes; `length`
/// is null or points to a `size_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_describe_log_record(
    record: *const LogRecordFields,
    text: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { describe(record, text, capacity, length) }.map_or_else(Status::value, |()| Status::Ok.value())
}

/// The work of [`cpb_describe_log_record`].
///
/// # Safety
///
/// As [`cpb_describe_log_record`].
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn describe(
    record: *const LogRecordFields,
    text: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> Result<(), Status> {
    if length.is_null() || !length.is_aligned() || text.is_null() && capacity != 0 {
        return Err(Status::InvalidArgument);
    }
    // The text is written neither over the record it describes nor over its own length.
    let outputs = [Span::bytes(text.cast_const(), capacity), Span::value(length.cast_const())];
    if outputs_overlap(&outputs, &[Span::value(record)]) {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { struct_size_of(record.cast_mut())? };
    // Each field by itself, and of the key reference only the bytes it uses: a record the caller
    // made may hold bytes never written past them.
    macro_rules! field {
        ($name:ident) => {
            // SAFETY: not null, aligned, and at least the size of the first minor version.
            unsafe { (&raw const (*record).$name).read() }
        };
    }
    let invalid = Status::InvalidArgument;
    // SAFETY: as for each field; the key reference lies inside the record.
    let device = unsafe { given_reference(Span::NONE, &raw const (*record).device) }.ok_or(invalid)?;
    // The crate may give a record more fields: one this file does not know keeps its default.
    let mut described = LogRecord::default();
    described.level = LogLevel::from_value(field!(level)).ok_or(invalid)?;
    described.status = Status::from_value(field!(status)).ok_or(invalid)?;
    described.rule = Rule::from_value(field!(check)).ok_or(invalid)?;
    described.message_kind = field!(message_kind);
    described.packet_kind = field!(packet_kind);
    described.device = KeyReference::new(device).ok_or(invalid)?;
    described.transfer_number = Number::new(field!(transfer_number));
    described.packet_number = Number::new(field!(packet_number));
    described.underlying_code = field!(underlying_code);
    described.dropped_before = field!(dropped_before);
    described.time = field!(time);
    // A record holds the mode in force when it was made, never the mode that follows the build.
    described.diagnostics = DiagnosticsMode::from_value(field!(diagnostics))
        .filter(|mode| *mode != DiagnosticsMode::FollowBuild)
        .ok_or(invalid)?;
    // The description of a release record names neither text, and neither pointer is read for it.
    if described.diagnostics == DiagnosticsMode::Debug {
        let (section, source_location) = (field!(section), field!(source_location));
        // SAFETY: the library filled the record, and its pointers are to static texts.
        (described.section, described.source_location) =
            unsafe { (static_text(section), static_text(source_location)) };
    }
    let mut counted = cpb::device::log::TextLength::default();
    described.describe(&mut counted).map_err(|_| Status::Internal)?;
    let needed = counted.0.checked_add(1).ok_or(Status::Internal)?;
    if capacity < needed {
        // SAFETY: `length` is not null and aligned.
        unsafe { length.write(needed) };
        return Err(Status::BufferTooSmall);
    }
    // Zeros first, of which the last ends the text: the caller may never have written these bytes. Only
    // as many as the text needs, not the whole capacity, which may be any number.
    // SAFETY: `text` is not null (capacity is at least 1) and points to `capacity` bytes, of
    // which these are the first.
    let buffer = unsafe {
        text.write_bytes(0, needed);
        core::slice::from_raw_parts_mut(text.cast::<u8>(), counted.0)
    };
    let mut writer = cpb::device::log::TextBuffer::new(buffer);
    described.describe(&mut writer).map_err(|_| Status::Internal)?;
    // SAFETY: `length` is not null and aligned.
    unsafe { length.write(writer.written()) };
    Ok(())
}
