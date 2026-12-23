// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header that make the protocols of a device, define them and carry events and log
//! records.

use core::ffi::{c_char, c_void};
use core::fmt::Write;

use cpb::device::log::{TextBuffer, TextLength};
use cpb::device::names::DiagnosticsMode;
use cpb::status::Status;
use cpb_application_protocols::{
    Form, Handled, ModeOfRequest, ProtocolDefinition, Refusal, RequestMode, RequestModes, RequestResponse,
};
use cpb_ffi::core_api::{CoreHandle, EventFields, KeyReferenceFields};

use crate::memory::{
    Config, ProtocolsHandle, checked, last_core_status, make, reference, struct_size_of, text, value_of, wipe,
    with_core, with_protocols,
};
use crate::status::{Failure, ProtocolsStatus, REQUEST_MODE_NOT_TOLD, notifications_of, request_mode_of};
use crate::structures::{
    ConfigFields, DefinitionFields, ProtocolsEventFields, ProtocolsLogRecordFields, log_record_of, write_event,
    write_log_record,
};

/// `CPB_PROTOCOL_FORM_REQUEST_RESPONSE`.
const FORM_REQUEST_RESPONSE: u32 = 1;
/// `CPB_PROTOCOL_FORM_OTHER`.
const FORM_OTHER: u32 = 2;

#[allow(unsafe_code, reason = "a definition holds pointers of the caller")]
// SAFETY: the library reads a definition only during a call for its protocols, and the caller uses
// them from one thread at a time.
unsafe impl Sync for DefinitionFields {}

impl ModeOfRequest for DefinitionFields {
    #[allow(unsafe_code, reason = "calls the function of the application")]
    fn mode_of(&self, first_part: &[u8]) -> Option<RequestMode> {
        let first = if first_part.is_empty() { core::ptr::null() } else { first_part.as_ptr() };
        // SAFETY: the application gave the function and its context in the definition; the bytes are
        // those of a slice.
        request_mode_of(unsafe { self.mode_of_request?(self.mode_context, first, first_part.len()) })
    }
}

/// The work of [`cpb_describe_protocols_log_record`].
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn describe(
    record: *const ProtocolsLogRecordFields,
    text: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> Result<(), Failure> {
    const INTERNAL: Failure = Failure::Refusal(Refusal::LogicalDevice(Status::Internal));
    let length = checked(length)?;
    if text.is_null() && capacity != 0 {
        return Err(Failure::ARGUMENT);
    }
    // SAFETY: the caller keeps the contract of the crate.
    let record = unsafe {
        struct_size_of(record)?;
        log_record_of(record)?
    };
    let mut counted = TextLength::default();
    write!(counted, "{record}").map_err(|_| INTERNAL)?;
    let needed = counted.0.checked_add(1).ok_or(INTERNAL)?;
    if capacity < needed {
        // SAFETY: the pointer is checked.
        unsafe { length.write(needed) };
        return Err(Failure::Status(ProtocolsStatus::BufferTooSmall));
    }
    // Zeros first, of which the last ends the text; only as many bytes as the text needs, since the
    // capacity may be any number.
    // SAFETY: the text is not null, since the capacity is at least 1, and it has `capacity` bytes, of
    // which these are the first.
    let buffer = unsafe {
        text.write_bytes(0, needed);
        core::slice::from_raw_parts_mut(text.cast::<u8>(), counted.0)
    };
    write!(TextBuffer::new(buffer), "{record}").map_err(|_| INTERNAL)?;
    // SAFETY: the pointer is checked.
    unsafe { length.write(counted.0) };
    Ok(())
}

/// `cpb_protocols_memory_size`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_memory_size(config: *const ConfigFields, size: *mut usize) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        value_of(checked(size).and_then(|size| {
            size.write(Config::read(config)?.size());
            Ok(())
        }))
    }
}

/// `cpb_protocols_init`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_init(
    protocols: *mut *mut ProtocolsHandle,
    memory: *mut c_void,
    memory_size: usize,
    config: *const ConfigFields,
    core: *mut CoreHandle,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        value_of(checked(protocols).and_then(|protocols| {
            protocols.write(make(memory, memory_size, &Config::read(config)?, core)?);
            Ok(())
        }))
    }
}

/// `cpb_protocols_wipe`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_wipe(protocols: *mut ProtocolsHandle) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { value_of(wipe(protocols)) }
}

/// `cpb_protocols_last_core_status`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_last_core_status(
    protocols: *const ProtocolsHandle,
    core_status: *mut u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        value_of(checked(core_status).and_then(|core_status| {
            core_status.write(last_core_status(protocols)?.value());
            Ok(())
        }))
    }
}

/// `cpb_protocols_define_protocol`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_define_protocol(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    definition: *const DefinitionFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            struct_size_of(definition)?;
            // SAFETY: the pointer is checked; the caller keeps the definition as long as it is in use.
            let definition: &'static DefinitionFields = &*definition;
            let form = match definition.form {
                FORM_REQUEST_RESPONSE => Form::RequestResponse(RequestResponse {
                    longest_request: definition.longest_request,
                    longest_response: definition.longest_response,
                    modes: match (definition.mode, definition.mode_of_request) {
                        (REQUEST_MODE_NOT_TOLD, Some(_)) => RequestModes::ByBody(definition),
                        (mode, _) => RequestModes::All(request_mode_of(mode).ok_or(Failure::ARGUMENT)?),
                    },
                    notifications: notifications_of(definition.notifications, definition.longest_notification)
                        .ok_or(Failure::ARGUMENT)?,
                }),
                FORM_OTHER => Form::Other { longest_transfer: definition.longest_transfer },
                _ => return Err(Failure::ARGUMENT),
            };
            let private_name = text(definition.private_name)?;
            let number = definition.number;
            Ok(protocols.define_protocol(core, ProtocolDefinition { number, private_name, form })?)
        })
    }
}

/// `cpb_protocols_set_taken_from`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_set_taken_from(
    protocols: *mut ProtocolsHandle,
    protocol: u16,
    device: *const KeyReferenceFields,
    taken: bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols(protocols, |protocols| Ok(protocols.set_taken_from(protocol, &reference(device)?, taken)?))
    }
}

/// `cpb_protocols_set_diagnostics_mode`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_set_diagnostics_mode(protocols: *mut ProtocolsHandle, mode: u32) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols(protocols, |protocols| {
            protocols.set_diagnostics_mode(DiagnosticsMode::from_value(mode).ok_or(Failure::ARGUMENT)?);
            Ok(())
        })
    }
}

/// `cpb_protocols_forget_device`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_forget_device(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    device: *const KeyReferenceFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { with_core(protocols, core, |protocols, core| Ok(protocols.forget_device(core, &reference(device)?)?)) }
}

/// `cpb_protocols_handle_event`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_handle_event(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    event: *const EventFields,
    taken: *mut bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let taken = checked(taken)?;
            let (event, state_version) = core.take_event(event)?;
            taken.write(protocols.handle_event(core, now, &event, state_version) == Handled::Taken);
            Ok(())
        })
    }
}

/// `cpb_protocols_advance`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_advance(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            protocols.advance(core, now);
            Ok(())
        })
    }
}

/// `cpb_protocols_poll_event`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_poll_event(
    protocols: *mut ProtocolsHandle,
    event: *mut ProtocolsEventFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols(protocols, |protocols| {
            let struct_size = struct_size_of(event)?;
            write_event(event, &protocols.poll_event().ok_or(Failure::EMPTY)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_protocols_poll_log`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_protocols_poll_log(
    protocols: *mut ProtocolsHandle,
    record: *mut ProtocolsLogRecordFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols(protocols, |protocols| {
            let struct_size = struct_size_of(record)?;
            write_log_record(record, &protocols.poll_log().ok_or(Failure::EMPTY)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_describe_protocols_log_record`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_describe_protocols_log_record(
    record: *const ProtocolsLogRecordFields,
    text: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { value_of(describe(record, text, capacity, length)) }
}
