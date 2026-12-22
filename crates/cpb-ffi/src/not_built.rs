// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header that this version of the library does not yet carry. Each is
//! defined with the parameters the header declares, reads none of them, and returns
//! `CPB_STATUS_NOT_BUILT`, so that a program written against the whole header links and learns at
//! run time which functions it can use (`api.md` A.5). Every pointer is passed as `void *` of the
//! same width; this file names none of the structures behind them.

use core::ffi::{c_char, c_void};

use cpb::status::Status;

/// `cpb_core_issue_bootstrapping_code`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_issue_bootstrapping_code(
    _core: *mut c_void,
    _now: u64,
    _valid_seconds: u32,
    _new_device: *const c_void,
    _code: *mut u8,
    _capacity: usize,
    _length: *mut usize,
    _code_id: *mut u32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_accept_bootstrapping_code`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_accept_bootstrapping_code(
    _core: *mut c_void,
    _now: u64,
    _valid_seconds: u32,
    _code: *const u8,
    _length: usize,
    _code_id: *mut u32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_issue_device_bootstrapping_code`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_issue_device_bootstrapping_code(
    _core: *mut c_void,
    _code: *mut u8,
    _capacity: usize,
    _length: *mut usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_start_bootstrapping`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_start_bootstrapping(
    _core: *mut c_void,
    _now: u64,
    _code: *const u8,
    _code_length: usize,
    _proposed_display_name: *const u8,
    _name_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_issue_short_code`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_issue_short_code(
    _core: *mut c_void,
    _pbkdf_iterations: u32,
    _digits: *mut c_char,
    _capacity: usize,
    _length: *mut usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_open_short_code_window`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_open_short_code_window(
    _core: *mut c_void,
    _now: u64,
    _window_seconds: u32,
    _proposed_display_name: *const u8,
    _name_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_close_short_code_window`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_close_short_code_window(_core: *mut c_void, _now: u64) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_enter_short_code`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_enter_short_code(
    _core: *mut c_void,
    _now: u64,
    _valid_seconds: u32,
    _digits: *const c_char,
    _length: usize,
    _code_id: *mut u32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_revoke_bootstrapping_code`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_revoke_bootstrapping_code(_core: *mut c_void, _now: u64, _code_id: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_create_group`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_create_group(
    _core: *mut c_void,
    _cipher_suite: u32,
    _owner_key: *const u8,
    _owner_key_length: usize,
    _next_owner_key: *const u8,
    _next_owner_key_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_take_group_copy`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_take_group_copy(
    _core: *mut c_void,
    _now: u64,
    _copy_length: u64,
    _offset: u64,
    _bytes: *const u8,
    _length: usize,
    _next_owner_key: *const u8,
    _next_owner_key_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_get_admission_request`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_get_admission_request(_core: *const c_void, _position: u32, _request: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_drop_admission_request`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_drop_admission_request(_core: *mut c_void, _code_number: *const u8, _length: usize) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_begin`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_begin(_core: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_add_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_add_member(
    _core: *mut c_void,
    _code_number: *const u8,
    _code_number_length: usize,
    _display_name: *const u8,
    _name_length: usize,
    _line_index: *mut u16,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_remove_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_remove_member(_core: *mut c_void, _device: *const c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_find_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_find_member(
    _core: *const c_void,
    _device: *const c_void,
    _line_index: *mut u16,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_set_permissions`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_set_permissions(
    _core: *mut c_void,
    _sender_line: u16,
    _first_receiver_line: u16,
    _receiver_count: u16,
    _allowed: bool,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_set_session_lifetime`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_set_session_lifetime(_core: *mut c_void, _seconds: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_draft_set_group_name`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_draft_set_group_name(
    _core: *mut c_void,
    _display_name: *const u8,
    _name_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_approve_draft`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_approve_draft(_core: *mut c_void, _now: u64) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_update_owner_key`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_update_owner_key(
    _core: *mut c_void,
    _now: u64,
    _next_owner_key: *const u8,
    _next_owner_key_length: usize,
    _new_next_owner_key: *const u8,
    _new_next_owner_key_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_sign_group_closure`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_sign_group_closure(
    _core: *mut c_void,
    _next_owner_key: *const u8,
    _next_owner_key_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}
