// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header that this version of the library does not yet carry. Each is
//! defined with the parameters the header declares, reads none of them, and returns
//! `CPB_STATUS_NOT_BUILT`, so that a program written against the whole header links and learns at
//! run time which functions it can use (`api.md` A.5). Every pointer is passed as `void *` of the
//! same width; this file names none of the structures behind them.

use core::ffi::{c_char, c_void};

use cpb::status::Status;

/// `cpb_core_bind_group`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_bind_group(_core: *mut c_void, _group: *const c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_set_session_lifetime`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_set_session_lifetime(_core: *mut c_void, _seconds: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_receive`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_receive(
    _core: *mut c_void,
    _now: u64,
    _from: *const c_void,
    _message_length: u64,
    _offset: u64,
    _bytes: *const u8,
    _length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_handle_timeout`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_handle_timeout(_core: *mut c_void, _now: u64) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_poll_deadline`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_poll_deadline(_core: *const c_void, _deadline: *mut u64) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_poll_transmit`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_poll_transmit(_core: *mut c_void, _transmit: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_poll_signature_request`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_poll_signature_request(_core: *mut c_void, _request: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_supply_signature`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_supply_signature(
    _core: *mut c_void,
    _request_id: u32,
    _signature: *const u8,
    _length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_cancel_signature_request`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_cancel_signature_request(_core: *mut c_void, _request_id: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_get_peer`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_get_peer(_core: *const c_void, _position: u32, _peer: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_get_peer_address`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_get_peer_address(
    _core: *const c_void,
    _device: *const c_void,
    _position: u32,
    _address: *mut c_void,
    _last_received: *mut u64,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_open_transfer`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_open_transfer(
    _core: *mut c_void,
    _now: u64,
    _receiver: *const c_void,
    _max_transfer_length: u32,
    _application_protocol: u16,
    _transfer_number: *mut u32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_send_data`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_send_data(
    _core: *mut c_void,
    _now: u64,
    _receiver: *const c_void,
    _transfer_number: u32,
    _packet_number: u32,
    _end_of_transfer: bool,
    _payload: *const u8,
    _length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_cancel_transfer`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_cancel_transfer(
    _core: *mut c_void,
    _now: u64,
    _receiver: *const c_void,
    _transfer_number: u32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_set_receive_limit`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_set_receive_limit(_core: *mut c_void, _application_protocol: u16, _max_packets: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_forget_transfers`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_forget_transfers(_core: *mut c_void, _sender: *const c_void, _threshold: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_forget_packets`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_forget_packets(
    _core: *mut c_void,
    _sender: *const c_void,
    _transfer_number: u32,
    _threshold: u32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_suspend_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_suspend_member(_core: *mut c_void, _now: u64, _member: *const c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_cancel_suspension`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_cancel_suspension(_core: *mut c_void, _now: u64, _member: *const c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_core_certify_group_state`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_core_certify_group_state(_core: *mut c_void, _now: u64) -> u32 {
    Status::NotBuilt.value()
}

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

/// `cpb_tool_memory_size`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_memory_size(_config: *const c_void, _size: *mut usize) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_init`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_init(
    _tool: *mut *mut c_void,
    _memory: *mut c_void,
    _memory_size: usize,
    _config: *const c_void,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_wipe`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_wipe(_tool: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_set_diagnostics_mode`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_set_diagnostics_mode(_tool: *mut c_void, _mode: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_add_entropy`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_add_entropy(_tool: *mut c_void, _bytes: *const u8, _length: usize) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_load_record`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_load_record(
    _tool: *mut c_void,
    _record_kind: u32,
    _record_index: u32,
    _record_length: u64,
    _offset: u64,
    _bytes: *const u8,
    _length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_set_external_owner_keys`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_set_external_owner_keys(
    _tool: *mut c_void,
    _owner_key: *const u8,
    _owner_key_length: usize,
    _next_owner_key: *const u8,
    _next_owner_key_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_set_external_next_owner_key`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_set_external_next_owner_key(
    _tool: *mut c_void,
    _public_key: *const u8,
    _length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_poll_signature_request`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_poll_signature_request(_tool: *mut c_void, _request: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_supply_signature`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_supply_signature(
    _tool: *mut c_void,
    _request_id: u32,
    _signature: *const u8,
    _length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_cancel_signature_request`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_cancel_signature_request(_tool: *mut c_void, _request_id: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_poll_key_erasure`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_poll_key_erasure(_tool: *mut c_void, _request: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_confirm_key_erasure`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_confirm_key_erasure(
    _tool: *mut c_void,
    _request_id: u32,
    _result: u32,
    _underlying_code: i32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_create_group`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_create_group(
    _tool: *mut c_void,
    _host_device_key: *const u8,
    _length: usize,
    _host_display_name: *const u8,
    _name_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_get_group`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_get_group(_tool: *const c_void, _group: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_begin`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_begin(_tool: *mut c_void, _kind: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_add_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_add_member(
    _tool: *mut c_void,
    _device_key: *const u8,
    _key_length: usize,
    _display_name: *const u8,
    _name_length: usize,
    _line_index: *mut u16,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_remove_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_remove_member(_tool: *mut c_void, _device: *const c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_find_member`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_find_member(
    _tool: *const c_void,
    _device: *const c_void,
    _line_index: *mut u16,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_set_permissions`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_set_permissions(
    _tool: *mut c_void,
    _sender_line: u16,
    _first_receiver_line: u16,
    _receiver_count: u16,
    _allowed: bool,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_set_host`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_set_host(_tool: *mut c_void, _host_line: u16, _host_max_members: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_set_session_lifetime`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_set_session_lifetime(_tool: *mut c_void, _seconds: u32) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_draft_set_group_name`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_draft_set_group_name(
    _tool: *mut c_void,
    _display_name: *const u8,
    _name_length: usize,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_approve_draft`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_approve_draft(_tool: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_update_owner_key`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_update_owner_key(_tool: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_close_group`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_close_group(_tool: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_release_alternate_group_state`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_release_alternate_group_state(_tool: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_give_owner_key_update`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_give_owner_key_update(_tool: *mut c_void, _bytes: *const u8, _length: usize) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_request_admission_requests`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_request_admission_requests(_tool: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_receive`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_receive(_tool: *mut c_void, _from: *const c_void, _bytes: *const u8, _length: usize) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_poll_transmit`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_poll_transmit(_tool: *mut c_void, _transmit: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_poll_store`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_poll_store(_tool: *mut c_void, _store: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_confirm_store`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_confirm_store(
    _tool: *mut c_void,
    _store_id: u32,
    _result: u32,
    _underlying_code: i32,
) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_poll_event`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_poll_event(_tool: *mut c_void, _event: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_poll_log`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_poll_log(_tool: *mut c_void, _record: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}

/// `cpb_tool_last_error`: not carried by this version of the library.
#[allow(unsafe_code, reason = "the name is the one the header declares; nothing is read")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_tool_last_error(_tool: *const c_void, _record: *mut c_void) -> u32 {
    Status::NotBuilt.value()
}
