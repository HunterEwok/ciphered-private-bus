// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the library says about itself, and its calls without an object.

use std::ffi::{CStr, c_char};

use cpb_application_protocols_sys::{
    self as sys, cpb_device_description, cpb_protocol_entry, cpb_protocols, cpb_protocols_config, cpb_protocols_event,
    cpb_protocols_log_record, cpb_protocols_status,
};
use cpb_simulator::device::struct_size;

/// What a call left out returned, with its name.
pub type NamedStatus = (&'static str, cpb_protocols_status);

/// `cpb_protocols_api_version`.
#[must_use]
pub fn version() -> u32 {
    // SAFETY: the function takes nothing.
    unsafe { sys::cpb_protocols_api_version() }
}

/// A static text of the library; empty for NULL or for bytes that are not UTF-8.
fn text_at(pointer: *const c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    // SAFETY: the library gives a static text that ends in a NUL.
    unsafe { CStr::from_ptr(pointer) }.to_str().unwrap_or_default().to_owned()
}

/// `cpb_protocols_status_text`.
#[must_use]
pub fn status_text(status: cpb_protocols_status) -> String {
    // SAFETY: the function takes any value.
    text_at(unsafe { sys::cpb_protocols_status_text(status) })
}

/// `cpb_exchange_error_name`.
#[must_use]
pub fn error_name(error_code: u16) -> String {
    // SAFETY: the function takes any value.
    text_at(unsafe { sys::cpb_exchange_error_name(error_code) })
}

/// `cpb_protocols_status_may_pass`.
#[must_use]
pub fn may_pass(status: cpb_protocols_status) -> bool {
    // SAFETY: the function takes any value.
    unsafe { sys::cpb_protocols_status_may_pass(status) }
}

/// The status and the size of `cpb_protocols_memory_size` for a configuration.
#[must_use]
pub fn memory_size(config: &cpb_protocols_config) -> (cpb_protocols_status, usize) {
    let mut size = 0usize;
    // SAFETY: both pointers are valid for the call.
    let status = unsafe { sys::cpb_protocols_memory_size(config, &raw mut size) };
    (status, size)
}

/// The status of every call that takes a pointer that must not be NULL, given NULL.
#[must_use]
pub fn calls_with_null(config: &cpb_protocols_config) -> Vec<NamedStatus> {
    let none: *mut cpb_protocols = std::ptr::null_mut();
    let mut size = 0usize;
    let mut event = cpb_protocols_event { struct_size: struct_size::<cpb_protocols_event>(), ..Default::default() };
    let mut record =
        cpb_protocols_log_record { struct_size: struct_size::<cpb_protocols_log_record>(), ..Default::default() };
    let mut entry = cpb_protocol_entry { struct_size: struct_size::<cpb_protocol_entry>(), ..Default::default() };
    let description = std::ptr::null::<cpb_device_description>();
    // SAFETY: every pointer is valid for its call or NULL, which the library refuses.
    unsafe {
        vec![
            ("cpb_protocols_memory_size without config", {
                sys::cpb_protocols_memory_size(std::ptr::null(), &raw mut size)
            }),
            ("cpb_protocols_memory_size without size", {
                sys::cpb_protocols_memory_size(config, std::ptr::null_mut())
            }),
            ("cpb_protocols_init", {
                let mut object = none;
                sys::cpb_protocols_init(&raw mut object, std::ptr::null_mut(), 0, config, std::ptr::null_mut())
            }),
            ("cpb_protocols_wipe", sys::cpb_protocols_wipe(none)),
            ("cpb_protocols_poll_event", sys::cpb_protocols_poll_event(none, &raw mut event)),
            ("cpb_protocols_poll_log", sys::cpb_protocols_poll_log(none, &raw mut record)),
            ("cpb_protocols_advance", sys::cpb_protocols_advance(none, std::ptr::null_mut(), 0)),
            ("cpb_get_protocol_entry", sys::cpb_get_protocol_entry(description, 0, &raw mut entry)),
        ]
    }
}
