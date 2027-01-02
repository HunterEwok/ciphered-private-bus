// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for application data (`object-transfer.md` 6).

use core::ffi::c_char;

use cpb_application_protocols::{
    APPLICATION_DATA_SALT_LENGTH, ApplicationData, ApplicationDataEntries, ApplicationDataEntry, ApplicationDataState,
    MAX_APPLICATION_DATA_LENGTH, Refusal, change_application_data,
};
use cpb_ffi::core_api::{CoreHandle, LentBytes};

use crate::memory::{ProtocolsHandle, checked, given, status_of, struct_size_of, text, value_of, values, with_core};
use crate::status::{Failure, ProtocolsStatus};
use crate::structures::{
    ApplicationDataEntryFields, ApplicationDataFields, write_application_data, write_application_data_entry,
};

/// The values of `cpb_application_data_state`.
pub(crate) const APPLICATION_DATA_NONE: u32 = 1;
pub(crate) const APPLICATION_DATA_NOT_RECEIVED: u32 = 2;
pub(crate) const APPLICATION_DATA_RECEIVED: u32 = 3;
pub(crate) const APPLICATION_DATA_MALFORMED: u32 = 4;

/// Writes the entry that `find` gives of the entries of `data`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn write_found<'a>(
    data: *const ApplicationDataFields,
    entry: *mut ApplicationDataEntryFields,
    find: impl FnOnce(ApplicationDataEntries<'a>) -> Result<Option<ApplicationDataEntry<'a>>, Failure>,
) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        let struct_size = struct_size_of(entry)?;
        struct_size_of(data)?;
        let entries = (&raw const (*data).entries).read();
        let found = find(ApplicationDataEntries::new(values(entries.bytes, entries.length)?))?;
        write_application_data_entry(entry, &found.ok_or(Failure::EMPTY)?, struct_size);
    }
    Ok(())
}

/// The work of [`cpb_change_application_data`].
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn change(
    (earlier, earlier_length): (*const u8, usize),
    name: *const c_char,
    value: *const LentBytes,
    salt: *const u8,
    (buffer, capacity): (*mut u8, usize),
    length: *mut usize,
) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        let length = checked(length)?;
        let name = text(name)?;
        let salt = values(checked(salt.cast_mut())?.cast_const(), APPLICATION_DATA_SALT_LENGTH)?;
        let salt = salt.try_into().map_err(|_| Failure::ARGUMENT)?;
        let value = if value.is_null() {
            None
        } else {
            let value = given(value)?;
            Some(values(value.bytes, value.length)?)
        };
        let earlier_bytes = values(earlier, earlier_length)?;
        let earlier = if earlier_bytes.is_empty() {
            ApplicationData::EMPTY
        } else {
            ApplicationData::read(earlier_bytes).ok_or(Failure::ARGUMENT)?
        };
        // The caller may never have written the buffer. Only as much of it is used as data can have.
        let longest = usize::try_from(MAX_APPLICATION_DATA_LENGTH).map_err(|_| Failure::ARGUMENT)?;
        let used = capacity.min(longest);
        let buffer = if used == 0 {
            &mut []
        } else {
            let buffer = checked(buffer)?;
            buffer.write_bytes(0, used);
            core::slice::from_raw_parts_mut(buffer, used)
        };
        let changed = change_application_data(&earlier, name, value, salt, buffer).map_err(|refusal| {
            let may_fit = refusal == Refusal::TooLong && used < longest;
            if may_fit { Failure::Status(ProtocolsStatus::BufferTooSmall) } else { refusal.into() }
        })?;
        length.write(changed.ok_or(Failure::EMPTY)?);
    }
    Ok(())
}

/// `cpb_read_application_data`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_read_application_data(
    bytes: *const u8,
    length: usize,
    data: *mut ApplicationDataFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let struct_size = struct_size_of(data)?;
            let read = ApplicationData::read(values(bytes, length)?).ok_or(Failure::ARGUMENT)?;
            write_application_data(data, &read, struct_size);
            Ok(())
        })
    }
}

/// `cpb_get_application_data_entry`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_get_application_data_entry(
    data: *const ApplicationDataFields,
    position: u32,
    entry: *mut ApplicationDataEntryFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        value_of(write_found(data, entry, |mut entries| {
            Ok(entries.nth(usize::try_from(position).map_err(|_| Failure::EMPTY)?))
        }))
    }
}

/// `cpb_find_application_data_entry`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_find_application_data_entry(
    data: *const ApplicationDataFields,
    name: *const c_char,
    entry: *mut ApplicationDataEntryFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { value_of(write_found(data, entry, |entries| Ok(entries.named(text(name)?)))) }
}

/// `cpb_change_application_data`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_change_application_data(
    earlier: *const u8,
    earlier_length: usize,
    name: *const c_char,
    value: *const LentBytes,
    salt: *const u8,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { value_of(change((earlier, earlier_length), name, value, salt, (buffer, capacity), length)) }
}

/// The value of `cpb_application_data_state` and the data to write with it.
pub(crate) fn told(state: ApplicationDataState<'_>) -> (u32, ApplicationData<'_>) {
    match state {
        ApplicationDataState::NoData => (APPLICATION_DATA_NONE, ApplicationData::EMPTY),
        ApplicationDataState::NotReceived => (APPLICATION_DATA_NOT_RECEIVED, ApplicationData::EMPTY),
        ApplicationDataState::Received(read) => (APPLICATION_DATA_RECEIVED, read),
        ApplicationDataState::Malformed => (APPLICATION_DATA_MALFORMED, ApplicationData::EMPTY),
    }
}

/// `cpb_protocols_get_application_data_state`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_get_application_data_state(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    held: *const u8,
    length: usize,
    state: *mut u32,
    data: *mut ApplicationDataFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let (state, struct_size) = (checked(state)?, struct_size_of(data)?);
            let held = if held.is_null() { None } else { Some(values(held, length)?) };
            let (value, read) = told(protocols.application_data_state(core, now, held)?);
            state.write(value);
            write_application_data(data, &read, struct_size);
            Ok(())
        })
    }
}
