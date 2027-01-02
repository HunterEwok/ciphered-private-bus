// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The protocols in the memory of the application, and the pointers it passes.
//!
//! The memory given to `cpb_protocols_init` holds a [`ProtocolsObject`] at its start and the tables of
//! the protocols behind it.

use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;

use cpb::device::events::Event;
use cpb::device::log::KeyReference;
use cpb::status::Status;
use cpb_application_protocols::{ApplicationProtocols, Limits, Plan, Tables};
use cpb_ffi::core_api::{CoreHandle, EventFields, KeyReferenceFields, MEMORY_ALIGNMENT};

use crate::core_device::{CoreDevice, CoreLimits, EventPayload, read_event};
use crate::status::{Failure, ProtocolsStatus};
use crate::structures::{ConfigFields, NoPadding};

/// The mark of live protocols: the bytes "CPAP".
pub(crate) const LIVE_MARK: u32 = 0x4350_4150;
/// The mark that wiped protocols leave: the bytes "WIPE".
pub(crate) const WIPED_MARK: u32 = 0x5749_5045;
/// The most bytes one object can span.
const MAX_OBJECT_SIZE: usize = isize::MAX.unsigned_abs();

/// `cpb_protocols`: the handle, the address of the memory. It has no fields of its own.
#[derive(Debug)]
#[repr(C)]
pub struct ProtocolsHandle {
    _opaque: [u8; 0],
}

/// The structure at the start of the memory.
#[repr(C)]
struct ProtocolsObject {
    mark: u32,
    memory_length: usize,
    core_limits: CoreLimits,
    /// The status with which the core refused last.
    core_status: Option<Status>,
    protocols: ApplicationProtocols<'static>,
}

const _: () = assert!(align_of::<ProtocolsObject>() <= MEMORY_ALIGNMENT, "the object fits the alignment of the memory");
const _: () = assert!(core::mem::offset_of!(ProtocolsObject, mark) == 0, "the mark is the first field");

/// Where one table lies in the memory of the caller.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TablePlace {
    offset: usize,
    count: usize,
}

/// Lays tables one behind the other.
pub(crate) struct LayoutWriter {
    /// The bytes laid out so far.
    pub(crate) end: usize,
}

impl LayoutWriter {
    pub(crate) fn table<T>(&mut self, count: usize) -> Option<TablePlace> {
        const { assert!(align_of::<T>() <= MEMORY_ALIGNMENT, "every table fits the alignment of the memory") };
        let offset = self.end.checked_next_multiple_of(align_of::<T>())?;
        self.end = offset.checked_add(count.checked_mul(size_of::<T>())?)?;
        (self.end <= MAX_OBJECT_SIZE).then_some(TablePlace { offset, count })
    }
}

/// Where each table of [`Tables`] lies, and the bytes of the whole.
struct Layout {
    exchanges: TablePlace,
    outgoing: TablePlace,
    incoming: TablePlace,
    records: TablePlace,
    sources: TablePlace,
    transfers: TablePlace,
    protocols: TablePlace,
    exceptions: TablePlace,
    log: TablePlace,
    requests: TablePlace,
    outgoing_messages: TablePlace,
    incoming_messages: TablePlace,
    windows: TablePlace,
    size: usize,
}

impl Layout {
    fn new(plan: &Plan) -> Option<Self> {
        use cpb_application_protocols as p;
        let mut writer = LayoutWriter { end: size_of::<ProtocolsObject>() };
        Some(Self {
            exchanges: writer.table::<Option<p::Exchange>>(plan.exchanges)?,
            outgoing: writer.table::<Option<p::Outgoing>>(plan.outgoing)?,
            incoming: writer.table::<Option<p::Incoming>>(plan.incoming)?,
            records: writer.table::<Option<p::RequestRecord>>(plan.records)?,
            sources: writer.table::<Option<p::Source>>(plan.sources)?,
            transfers: writer.table::<Option<p::IncomingTransfer>>(plan.transfers)?,
            protocols: writer.table::<Option<p::ProtocolDefinition<'static>>>(plan.protocols)?,
            exceptions: writer.table::<Option<p::Exception>>(plan.exceptions)?,
            log: writer.table::<Option<p::LogRecord>>(plan.log)?,
            requests: writer.table::<u8>(plan.request_bytes)?,
            outgoing_messages: writer.table::<u8>(plan.outgoing_bytes)?,
            incoming_messages: writer.table::<u8>(plan.incoming_bytes)?,
            windows: writer.table::<u8>(plan.window_bytes)?,
            size: writer.end,
        })
    }
}

/// The configuration of the caller, checked.
pub(crate) struct Config {
    limits: Limits,
    core_limits: CoreLimits,
    layout: Layout,
}

impl Config {
    /// Reads the configuration.
    ///
    /// # Safety
    ///
    /// `config` is null or points to a `cpb_protocols_config`.
    #[allow(unsafe_code, reason = "reads the configuration the caller passes")]
    pub(crate) unsafe fn read(config: *const ConfigFields) -> Result<Self, Failure> {
        // SAFETY: the caller keeps the contract of `# Safety`; the pointer is checked first.
        let given = unsafe {
            struct_size_of(config)?;
            config.read()
        };
        let fields = given.limits;
        let too_large = Failure::Status(ProtocolsStatus::MemoryTooSmall);
        let count = |value: u32| usize::try_from(value).map_err(|_| too_large);
        let limits = Limits {
            max_exchanges: count(fields.max_exchanges)?,
            longest_request_sent: fields.longest_request_sent,
            max_outgoing_messages: count(fields.max_outgoing_messages)?,
            longest_message_sent: fields.longest_message_sent,
            max_incoming_messages: count(fields.max_incoming_messages)?,
            longest_message_taken: fields.longest_message_taken,
            max_messages_per_sender: count(fields.max_messages_per_sender)?,
            max_request_records: count(fields.max_request_records)?,
            max_request_sources: count(fields.max_request_sources)?,
            max_remembered_transfers: count(fields.max_remembered_transfers)?,
            max_protocols: count(fields.max_protocols)?,
            max_exceptions: count(fields.max_exceptions)?,
            max_log_records: count(fields.max_log_records)?,
        };
        let plan = limits.plan(given.max_open_transfers, given.receive_window).ok_or(too_large)?;
        let layout = Layout::new(&plan).ok_or(too_large)?;
        let core_limits =
            CoreLimits { max_open_transfers: given.max_open_transfers, receive_window: given.receive_window };
        Ok(Self { limits, core_limits, layout })
    }

    /// The bytes the protocols need.
    pub(crate) const fn size(&self) -> usize {
        self.layout.size
    }
}

/// Writes `None`, or a zero byte, into each entry of a table and gives it.
///
/// # Safety
///
/// The entries at `place` lie in `memory`, aligned, and nothing else uses them for the life of the
/// object that gets the table.
#[allow(unsafe_code, reason = "places a table in the memory the caller gives")]
pub(crate) unsafe fn place_table<T: Default>(memory: *mut c_void, place: TablePlace) -> &'static mut [T] {
    // SAFETY: the caller keeps the contract of `# Safety`; every entry is written before it is read.
    unsafe {
        let first = memory.byte_add(place.offset).cast::<MaybeUninit<T>>();
        for entry in core::slice::from_raw_parts_mut(first, place.count) {
            entry.write(T::default());
        }
        core::slice::from_raw_parts_mut(first.cast::<T>(), place.count)
    }
}

/// Makes the protocols of the core in the memory of the caller.
///
/// # Safety
///
/// `memory` is null or points to `memory_size` bytes that nothing else uses until the wipe; `core` is
/// null or a handle of `cpb_core_init`, which no other call uses meanwhile.
#[allow(unsafe_code, reason = "places the protocols in the memory the caller gives")]
pub(crate) unsafe fn make(
    memory: *mut c_void,
    memory_size: usize,
    config: &Config,
    core: *mut CoreHandle,
) -> Result<*mut ProtocolsHandle, Failure> {
    if memory.is_null() {
        return Err(Failure::ARGUMENT);
    }
    if memory.align_offset(MEMORY_ALIGNMENT) != 0 {
        return Err(Failure::Status(ProtocolsStatus::MisalignedMemory));
    }
    if memory_size < config.size() {
        return Err(Failure::Status(ProtocolsStatus::MemoryTooSmall));
    }
    // The wipe erases the whole memory as one object, which spans no more bytes.
    if memory_size > MAX_OBJECT_SIZE {
        return Err(Failure::ARGUMENT);
    }
    let layout = &config.layout;
    // SAFETY: the memory is aligned to `MEMORY_ALIGNMENT`, which the alignment of the object and of
    // every entry divides; the layout puts each table behind the object, apart from the others and
    // within `memory_size`. The caller keeps the rest of the contract of `# Safety`.
    unsafe {
        let device = CoreDevice::new(core, config.core_limits, &[])?;
        let tables = Tables {
            exchanges: place_table(memory, layout.exchanges),
            outgoing: place_table(memory, layout.outgoing),
            incoming: place_table(memory, layout.incoming),
            records: place_table(memory, layout.records),
            sources: place_table(memory, layout.sources),
            transfers: place_table(memory, layout.transfers),
            protocols: place_table(memory, layout.protocols),
            exceptions: place_table(memory, layout.exceptions),
            log: place_table(memory, layout.log),
            requests: place_table(memory, layout.requests),
            outgoing_messages: place_table(memory, layout.outgoing_messages),
            incoming_messages: place_table(memory, layout.incoming_messages),
            windows: place_table(memory, layout.windows),
        };
        memory.cast::<ProtocolsObject>().write(ProtocolsObject {
            mark: LIVE_MARK,
            memory_length: memory_size,
            core_limits: config.core_limits,
            core_status: None,
            protocols: ApplicationProtocols::new(config.limits, tables, &device)?,
        });
    }
    Ok(memory.cast())
}

/// The object of live protocols.
///
/// # Safety
///
/// `handle` is null, or the memory of protocols made by [`make`], live or wiped.
#[allow(unsafe_code, reason = "reads the mark of the object behind a handle")]
unsafe fn live_object(handle: *const ProtocolsHandle) -> Result<*mut ProtocolsObject, Failure> {
    let object = handle.cast::<ProtocolsObject>().cast_mut();
    if object.is_null() || !object.is_aligned() {
        return Err(Failure::ARGUMENT);
    }
    // SAFETY: not null and aligned; the mark is a `u32` at the start of the memory of protocols, live
    // or wiped, read without a reference to the rest of the object.
    match unsafe { (&raw const (*object).mark).read() } {
        LIVE_MARK => Ok(object),
        WIPED_MARK => Err(Failure::Status(ProtocolsStatus::WrongState)),
        _ => Err(Failure::ARGUMENT),
    }
}

/// The value of the header for a result.
pub(crate) fn value_of(result: Result<(), Failure>) -> u32 {
    result.map_or_else(Failure::status, |()| ProtocolsStatus::Ok).value()
}

/// Runs `work` and gives its status as the header's value.
pub(crate) fn status_of(work: impl FnOnce() -> Result<(), Failure>) -> u32 {
    value_of(work())
}

/// Runs `work` on the protocols behind `handle` and gives its status as the header's value.
///
/// # Safety
///
/// As [`live_object`]; no other call uses the protocols meanwhile.
#[allow(unsafe_code, reason = "borrows the protocols behind a handle for one call")]
pub(crate) unsafe fn with_protocols(
    handle: *mut ProtocolsHandle,
    work: impl FnOnce(&mut ApplicationProtocols<'static>) -> Result<(), Failure>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`: a live object holds protocols, and no other
    // reference to them exists during the call.
    value_of(unsafe { live_object(handle).and_then(|object| work(&mut (*object).protocols)) })
}

/// As [`with_protocols`], for a handle the header passes as `const`.
///
/// # Safety
///
/// As [`with_protocols`].
#[allow(unsafe_code, reason = "borrows the protocols behind a handle for one call")]
pub(crate) unsafe fn with_protocols_read(
    handle: *const ProtocolsHandle,
    work: impl FnOnce(&ApplicationProtocols<'static>) -> Result<(), Failure>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`: nothing changes the object during the call.
    value_of(unsafe { live_object(handle).and_then(|object| work(&(*object).protocols)) })
}

/// Runs `work` on live protocols and their core, and keeps the status with which the core refused.
///
/// # Safety
///
/// `object` is one that [`live_object`] gave, and no other call uses the protocols meanwhile; `core` is
/// null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "borrows the protocols and the core behind their handles for one call")]
unsafe fn on_core(
    object: *mut ProtocolsObject,
    core: *mut CoreHandle,
    payload: &[u8],
    work: impl FnOnce(&mut ApplicationProtocols<'static>, &mut CoreDevice<'_>) -> Result<(), Failure>,
) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let object = &mut *object;
        let result = CoreDevice::new(core, object.core_limits, payload)
            .and_then(|mut device| work(&mut object.protocols, &mut device));
        if let Some(status) = result.err().and_then(Failure::core_status) {
            object.core_status = Some(status);
        }
        result
    }
}

/// Runs `work` on the protocols and their core.
///
/// # Safety
///
/// As [`with_protocols`]; `core` is null or a handle of `cpb_core_init`, and no other call uses it
/// meanwhile.
#[allow(unsafe_code, reason = "borrows the protocols and the core behind their handles for one call")]
pub(crate) unsafe fn with_core(
    handle: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    work: impl FnOnce(&mut ApplicationProtocols<'static>, &mut CoreDevice<'_>) -> Result<(), Failure>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    value_of(unsafe { live_object(handle).and_then(|object| on_core(object, core, &[], work)) })
}

/// Runs `work` on the protocols, their core and an event of the core with its number. The event is read
/// whole before the core is called.
///
/// # Safety
///
/// As [`with_core`]; `event` is null or points to an event that `cpb_core_poll_event` of the core filled
/// last, and the core was not called since.
#[allow(unsafe_code, reason = "reads the event the caller passes and borrows what the handles name for one call")]
pub(crate) unsafe fn with_event(
    handle: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    event: *const EventFields,
    work: impl FnOnce(&mut ApplicationProtocols<'static>, &mut CoreDevice<'_>, &Event, u64) -> Result<(), Failure>,
) -> u32 {
    let mut payload = EventPayload::new();
    // SAFETY: the caller keeps the contract of `# Safety`.
    value_of(unsafe {
        live_object(handle).and_then(|object| {
            let (event, number) = read_event(event, &mut payload)?;
            on_core(object, core, payload.bytes(), |protocols, core| work(protocols, core, &event, number))
        })
    })
}

/// The status with which the core refused last.
///
/// # Safety
///
/// As [`with_protocols_read`].
#[allow(unsafe_code, reason = "reads the object behind a handle")]
pub(crate) unsafe fn last_core_status(handle: *const ProtocolsHandle) -> Result<Status, Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`; the object is live.
    unsafe { live_object(handle).and_then(|object| (*object).core_status.ok_or(Failure::EMPTY)) }
}

/// Erases everything in the memory of the protocols but a mark.
///
/// # Safety
///
/// As [`with_protocols`].
#[allow(unsafe_code, reason = "erases the memory of the protocols")]
pub(crate) unsafe fn wipe(handle: *mut ProtocolsHandle) -> Result<(), Failure> {
    // SAFETY: the object is live; the length is the one given to init, which the memory has. No
    // reference into the memory is left once the protocols are dropped.
    unsafe {
        let object = live_object(handle)?;
        let memory_length = (*object).memory_length;
        core::ptr::drop_in_place(&raw mut (*object).protocols);
        // The caller may never have written the bytes between the tables and after the last one.
        let memory = core::slice::from_raw_parts_mut(object.cast::<MaybeUninit<u8>>(), memory_length);
        cpb::device::erase_memory(memory);
        object.cast::<u32>().write(WIPED_MARK);
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// The pointers of the caller.

/// The pointer itself, checked for null and alignment.
pub(crate) fn checked<T>(place: *mut T) -> Result<*mut T, Failure> {
    if place.is_null() || !place.is_aligned() { Err(Failure::ARGUMENT) } else { Ok(place) }
}

/// The `struct_size` of a structure of the caller, at least that of the first minor version.
///
/// # Safety
///
/// `place` is null, or points to a structure of the header whose first field `struct_size` is set and
/// which has at least `struct_size` bytes.
#[allow(unsafe_code, reason = "reads the first field of a structure the caller passes")]
pub(crate) unsafe fn struct_size_of<T>(place: *const T) -> Result<u32, Failure> {
    let place = checked(place.cast_mut())?;
    // SAFETY: not null and aligned; the first field is a `uint32_t` in every version.
    let struct_size = unsafe { place.cast::<u32>().read() };
    match usize::try_from(struct_size) {
        Ok(size) if size >= size_of::<T>() => Ok(struct_size),
        _ => Err(Failure::ARGUMENT),
    }
}

/// A value of the caller.
///
/// # Safety
///
/// `place` is null or points to a `T`.
#[allow(unsafe_code, reason = "reads a value the caller passes")]
pub(crate) unsafe fn given<T: NoPadding>(place: *const T) -> Result<T, Failure> {
    // SAFETY: not null and aligned; the caller keeps the rest of the contract of `# Safety`.
    Ok(unsafe { checked(place.cast_mut())?.read() })
}

/// The key reference of the caller: its `length` first, then only the bytes it uses, since the bytes
/// past them may never have been written.
///
/// # Safety
///
/// `place` is null or points to a `cpb_key_reference`.
#[allow(unsafe_code, reason = "reads a structure the caller passes")]
pub(crate) unsafe fn reference(place: *const KeyReferenceFields) -> Result<KeyReference, Failure> {
    let place = checked(place.cast_mut())?;
    // SAFETY: not null and aligned; the caller keeps the rest of the contract of `# Safety`, and no
    // more than the bytes the structure has are read.
    unsafe {
        let used = usize::from((&raw const (*place).length).read());
        if used > size_of_val(&(*place).bytes) {
            return Err(Failure::ARGUMENT);
        }
        let used = core::slice::from_raw_parts((&raw const (*place).bytes).cast::<u8>(), used);
        KeyReference::new(used).ok_or(Failure::ARGUMENT)
    }
}

/// `count` values of the caller: a null pointer only with a count of 0.
///
/// # Safety
///
/// `first` is null or points to `count` values, which stay unchanged during the call.
#[allow(unsafe_code, reason = "reads the memory the caller passes")]
pub(crate) unsafe fn values<'a, T: NoPadding>(first: *const T, count: usize) -> Result<&'a [T], Failure> {
    if count == 0 {
        return Ok(&[]);
    }
    let first = checked(first.cast_mut())?;
    if count.checked_mul(size_of::<T>()).is_none_or(|bytes| bytes > MAX_OBJECT_SIZE) {
        return Err(Failure::ARGUMENT);
    }
    // SAFETY: not null and aligned; the caller gives `count` values there.
    Ok(unsafe { core::slice::from_raw_parts(first, count) })
}

/// The text of the caller, which ends in a NUL; a null pointer is an empty text.
///
/// # Safety
///
/// `text` is null or points to bytes that end in a NUL and stay unchanged for `'a`.
#[allow(unsafe_code, reason = "reads the text the caller passes")]
pub(crate) unsafe fn text<'a>(text: *const c_char) -> Result<&'a str, Failure> {
    if text.is_null() {
        return Ok("");
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { CStr::from_ptr(text) }.to_str().map_err(|_| Failure::ARGUMENT)
}
