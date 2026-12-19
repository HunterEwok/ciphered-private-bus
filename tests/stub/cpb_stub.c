/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/* Written by tools/make_ffi.py from docs/spec/api.toml; do not edit by hand. */

/*
 * A library of include/cpb.h that does nothing on the bus: it makes objects, gives nothing
 * from its poll functions and answers every other call with CPB_STATUS_NOT_BUILT. The
 * conformance suite runs its simulator on it while no implementation is given; a test of the
 * bus fails on it.
 */

#include <stdint.h>
#include <string.h>

#include "cpb.h"

/* The mark the stub writes at the start of the memory of an object it made. */
#define STUB_MARK 0x53545542u
#define STUB_WIPED 0u

typedef struct stub_object {
    uint32_t mark;
} stub_object;

static cpb_status stub_memory_size(const void *config, size_t *size) {
    if (config == NULL || size == NULL) {
        return CPB_STATUS_INVALID_ARGUMENT;
    }
    *size = sizeof(stub_object);
    return CPB_STATUS_OK;
}

static cpb_status stub_init(void **object, void *memory, size_t memory_size, const void *config) {
    if (object == NULL || memory == NULL || config == NULL) {
        return CPB_STATUS_INVALID_ARGUMENT;
    }
    if ((uintptr_t)memory % CPB_MEMORY_ALIGNMENT != 0u) {
        return CPB_STATUS_MISALIGNED_MEMORY;
    }
    if (memory_size < sizeof(stub_object)) {
        return CPB_STATUS_MEMORY_TOO_SMALL;
    }
    ((stub_object *)memory)->mark = STUB_MARK;
    *object = memory;
    return CPB_STATUS_OK;
}

static cpb_status stub_wipe(void *object) {
    if (object == NULL) {
        return CPB_STATUS_INVALID_ARGUMENT;
    }
    if (((stub_object *)object)->mark != STUB_MARK) {
        return CPB_STATUS_WRONG_STATE;
    }
    ((stub_object *)object)->mark = STUB_WIPED;
    return CPB_STATUS_OK;
}

static cpb_error_class stub_status_class(cpb_status status) {
    switch (status) {
    case CPB_STATUS_OK: return CPB_ERROR_CLASS_NONE;
    case CPB_STATUS_EMPTY: return CPB_ERROR_CLASS_NONE;
    case CPB_STATUS_DISCARDED: return CPB_ERROR_CLASS_EXPECTED;
    case CPB_STATUS_INVALID_ARGUMENT: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_BUFFER_TOO_SMALL: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_MEMORY_TOO_SMALL: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_MISALIGNED_MEMORY: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_UNSUPPORTED_CIPHER_SUITE: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_NEEDS_ENTROPY: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_WRONG_STATE: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_NOT_PERMITTED: return CPB_ERROR_CLASS_NEEDS_PERSON;
    case CPB_STATUS_SUSPENDED: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_NOT_READY: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_NO_PEER_SESSION: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_TRANSFER_LIMIT: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_UNKNOWN_TRANSFER: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_NUMBER_EXHAUSTED: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_CAPACITY: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_STOPPED: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_NOT_HOST: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_STORAGE_FAILED: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_INVALID_RECORD: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_INTERNAL: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_NOT_BUILT: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_SIGNATURE_CANCELLED: return CPB_ERROR_CLASS_NEEDS_PERSON;
    case CPB_STATUS_HOST_MAY_LACK_MEMORY: return CPB_ERROR_CLASS_NEEDS_PERSON;
    case CPB_STATUS_NOT_IN_SUITE: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_RECORD_TOO_NEW: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_PEER_KEY_REVOKED: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_PEER_KEY_COPIED: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_SHORT_CODE_WINDOW_CLOSED: return CPB_ERROR_CLASS_NEEDS_PERSON;
    case CPB_STATUS_KEY_NOT_ERASED: return CPB_ERROR_CLASS_NEEDS_PERSON;
    case CPB_STATUS_GROUP_CLOSED: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_SEED_NOT_STORED: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_BLOCKED: return CPB_ERROR_CLASS_RETRY_LATER;
    default: return CPB_ERROR_CLASS_UNRECOVERABLE;
    }
}

static const char *stub_status_text(cpb_status status) {
    switch (status) {
    case CPB_STATUS_OK: return "CPB_STATUS_OK";
    case CPB_STATUS_EMPTY: return "CPB_STATUS_EMPTY";
    case CPB_STATUS_DISCARDED: return "CPB_STATUS_DISCARDED";
    case CPB_STATUS_INVALID_ARGUMENT: return "CPB_STATUS_INVALID_ARGUMENT";
    case CPB_STATUS_BUFFER_TOO_SMALL: return "CPB_STATUS_BUFFER_TOO_SMALL";
    case CPB_STATUS_MEMORY_TOO_SMALL: return "CPB_STATUS_MEMORY_TOO_SMALL";
    case CPB_STATUS_MISALIGNED_MEMORY: return "CPB_STATUS_MISALIGNED_MEMORY";
    case CPB_STATUS_UNSUPPORTED_CIPHER_SUITE: return "CPB_STATUS_UNSUPPORTED_CIPHER_SUITE";
    case CPB_STATUS_NEEDS_ENTROPY: return "CPB_STATUS_NEEDS_ENTROPY";
    case CPB_STATUS_WRONG_STATE: return "CPB_STATUS_WRONG_STATE";
    case CPB_STATUS_NOT_PERMITTED: return "CPB_STATUS_NOT_PERMITTED";
    case CPB_STATUS_SUSPENDED: return "CPB_STATUS_SUSPENDED";
    case CPB_STATUS_NOT_READY: return "CPB_STATUS_NOT_READY";
    case CPB_STATUS_NO_PEER_SESSION: return "CPB_STATUS_NO_PEER_SESSION";
    case CPB_STATUS_TRANSFER_LIMIT: return "CPB_STATUS_TRANSFER_LIMIT";
    case CPB_STATUS_UNKNOWN_TRANSFER: return "CPB_STATUS_UNKNOWN_TRANSFER";
    case CPB_STATUS_NUMBER_EXHAUSTED: return "CPB_STATUS_NUMBER_EXHAUSTED";
    case CPB_STATUS_CAPACITY: return "CPB_STATUS_CAPACITY";
    case CPB_STATUS_STOPPED: return "CPB_STATUS_STOPPED";
    case CPB_STATUS_NOT_HOST: return "CPB_STATUS_NOT_HOST";
    case CPB_STATUS_STORAGE_FAILED: return "CPB_STATUS_STORAGE_FAILED";
    case CPB_STATUS_INVALID_RECORD: return "CPB_STATUS_INVALID_RECORD";
    case CPB_STATUS_INTERNAL: return "CPB_STATUS_INTERNAL";
    case CPB_STATUS_NOT_BUILT: return "CPB_STATUS_NOT_BUILT";
    case CPB_STATUS_SIGNATURE_CANCELLED: return "CPB_STATUS_SIGNATURE_CANCELLED";
    case CPB_STATUS_HOST_MAY_LACK_MEMORY: return "CPB_STATUS_HOST_MAY_LACK_MEMORY";
    case CPB_STATUS_NOT_IN_SUITE: return "CPB_STATUS_NOT_IN_SUITE";
    case CPB_STATUS_RECORD_TOO_NEW: return "CPB_STATUS_RECORD_TOO_NEW";
    case CPB_STATUS_PEER_KEY_REVOKED: return "CPB_STATUS_PEER_KEY_REVOKED";
    case CPB_STATUS_PEER_KEY_COPIED: return "CPB_STATUS_PEER_KEY_COPIED";
    case CPB_STATUS_SHORT_CODE_WINDOW_CLOSED: return "CPB_STATUS_SHORT_CODE_WINDOW_CLOSED";
    case CPB_STATUS_KEY_NOT_ERASED: return "CPB_STATUS_KEY_NOT_ERASED";
    case CPB_STATUS_GROUP_CLOSED: return "CPB_STATUS_GROUP_CLOSED";
    case CPB_STATUS_SEED_NOT_STORED: return "CPB_STATUS_SEED_NOT_STORED";
    case CPB_STATUS_BLOCKED: return "CPB_STATUS_BLOCKED";
    default: return "unknown status";
    }
}

uint32_t cpb_api_version(void) {
    return CPB_API_VERSION;
}

uint32_t cpb_build_features(void) {
    return 0u;
}

cpb_status cpb_get_suite_lengths(cpb_cipher_suite cipher_suite, cpb_suite_lengths * lengths) {
    (void)cipher_suite; (void)lengths; return CPB_STATUS_NOT_BUILT;
}

cpb_error_class cpb_status_class(cpb_status status) {
    return stub_status_class(status);
}

const char * cpb_status_text(cpb_status status) {
    return stub_status_text(status);
}

cpb_status cpb_describe_log_record(const cpb_log_record * record, char * text, size_t capacity, size_t * length) {
    (void)record; (void)text; (void)capacity; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_memory_size(const cpb_core_config * config, size_t * size) {
    return stub_memory_size(config, size);
}

cpb_status cpb_core_init(cpb_core ** core, void * memory, size_t memory_size, const cpb_core_config * config) {
    return stub_init((void **)core, memory, memory_size, config);
}

cpb_status cpb_core_wipe(cpb_core * core) {
    return stub_wipe(core);
}

cpb_status cpb_core_set_diagnostics_mode(cpb_core * core, cpb_diagnostics_mode mode) {
    (void)core; (void)mode; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_add_entropy(cpb_core * core, const uint8_t * bytes, size_t length) {
    (void)core; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_load_record(cpb_core * core, cpb_record_kind record_kind, uint32_t record_index, uint64_t record_length, uint64_t offset, const uint8_t * bytes, size_t length) {
    (void)core; (void)record_kind; (void)record_index; (void)record_length; (void)offset; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_generate_device_key(cpb_core * core, cpb_cipher_suite cipher_suite) {
    (void)core; (void)cipher_suite; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_set_external_device_key(cpb_core * core, cpb_cipher_suite cipher_suite, const uint8_t * public_key, size_t length) {
    (void)core; (void)cipher_suite; (void)public_key; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_device_key(const cpb_core * core, uint8_t * buffer, size_t capacity, size_t * length) {
    (void)core; (void)buffer; (void)capacity; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_bind_group(cpb_core * core, const cpb_group_binding * group) {
    (void)core; (void)group; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_start_session(cpb_core * core, uint64_t now) {
    (void)core; (void)now; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_set_session_lifetime(cpb_core * core, uint32_t seconds) {
    (void)core; (void)seconds; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_receive(cpb_core * core, uint64_t now, const cpb_transport_address * from, uint64_t message_length, uint64_t offset, const uint8_t * bytes, size_t length) {
    (void)core; (void)now; (void)from; (void)message_length; (void)offset; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_handle_timeout(cpb_core * core, uint64_t now) {
    (void)core; (void)now; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_poll_deadline(const cpb_core * core, uint64_t * deadline) {
    (void)core; (void)deadline; return CPB_STATUS_EMPTY;
}

cpb_status cpb_core_poll_transmit(cpb_core * core, cpb_transmit * transmit) {
    (void)core; (void)transmit; return CPB_STATUS_EMPTY;
}

cpb_status cpb_core_poll_store(cpb_core * core, cpb_store * store) {
    (void)core; (void)store; return CPB_STATUS_EMPTY;
}

cpb_status cpb_core_confirm_store(cpb_core * core, uint32_t store_id, cpb_status result, int32_t underlying_code) {
    (void)core; (void)store_id; (void)result; (void)underlying_code; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_poll_event(cpb_core * core, cpb_event * event) {
    (void)core; (void)event; return CPB_STATUS_EMPTY;
}

cpb_status cpb_core_poll_log(cpb_core * core, cpb_log_record * record) {
    (void)core; (void)record; return CPB_STATUS_EMPTY;
}

cpb_status cpb_core_last_error(const cpb_core * core, cpb_log_record * record) {
    (void)core; (void)record; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_poll_signature_request(cpb_core * core, cpb_signature_request * request) {
    (void)core; (void)request; return CPB_STATUS_EMPTY;
}

cpb_status cpb_core_supply_signature(cpb_core * core, uint32_t request_id, const uint8_t * signature, size_t length) {
    (void)core; (void)request_id; (void)signature; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_cancel_signature_request(cpb_core * core, uint32_t request_id) {
    (void)core; (void)request_id; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_state(const cpb_core * core, cpb_core_state * state) {
    (void)core; (void)state; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_peer(const cpb_core * core, uint32_t position, cpb_peer_state * peer) {
    (void)core; (void)position; (void)peer; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_peer_address(const cpb_core * core, const cpb_key_reference * device, uint32_t position, cpb_transport_address * address, uint64_t * last_received) {
    (void)core; (void)device; (void)position; (void)address; (void)last_received; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_open_transfer(cpb_core * core, uint64_t now, const cpb_key_reference * receiver, uint32_t max_transfer_length, uint16_t application_protocol, uint32_t * transfer_number) {
    (void)core; (void)now; (void)receiver; (void)max_transfer_length; (void)application_protocol; (void)transfer_number; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_send_data(cpb_core * core, uint64_t now, const cpb_key_reference * receiver, uint32_t transfer_number, uint32_t packet_number, bool end_of_transfer, const uint8_t * payload, size_t length) {
    (void)core; (void)now; (void)receiver; (void)transfer_number; (void)packet_number; (void)end_of_transfer; (void)payload; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_cancel_transfer(cpb_core * core, uint64_t now, const cpb_key_reference * receiver, uint32_t transfer_number) {
    (void)core; (void)now; (void)receiver; (void)transfer_number; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_set_receive_limit(cpb_core * core, uint16_t application_protocol, uint32_t max_packets) {
    (void)core; (void)application_protocol; (void)max_packets; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_forget_transfers(cpb_core * core, const cpb_key_reference * sender, uint32_t threshold) {
    (void)core; (void)sender; (void)threshold; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_forget_packets(cpb_core * core, const cpb_key_reference * sender, uint32_t transfer_number, uint32_t threshold) {
    (void)core; (void)sender; (void)transfer_number; (void)threshold; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_suspend_member(cpb_core * core, uint64_t now, const cpb_key_reference * member) {
    (void)core; (void)now; (void)member; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_cancel_suspension(cpb_core * core, uint64_t now, const cpb_key_reference * member) {
    (void)core; (void)now; (void)member; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_certify_group_state(cpb_core * core, uint64_t now) {
    (void)core; (void)now; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_issue_bootstrapping_code(cpb_core * core, uint64_t now, uint32_t valid_seconds, const cpb_key_reference * new_device, uint8_t * code, size_t capacity, size_t * length, uint32_t * code_id) {
    (void)core; (void)now; (void)valid_seconds; (void)new_device; (void)code; (void)capacity; (void)length; (void)code_id; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_accept_bootstrapping_code(cpb_core * core, uint64_t now, uint32_t valid_seconds, const uint8_t * code, size_t length, uint32_t * code_id) {
    (void)core; (void)now; (void)valid_seconds; (void)code; (void)length; (void)code_id; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_issue_device_bootstrapping_code(cpb_core * core, uint8_t * code, size_t capacity, size_t * length) {
    (void)core; (void)code; (void)capacity; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_start_bootstrapping(cpb_core * core, uint64_t now, const uint8_t * code, size_t code_length, const uint8_t * proposed_display_name, size_t name_length) {
    (void)core; (void)now; (void)code; (void)code_length; (void)proposed_display_name; (void)name_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_issue_short_code(cpb_core * core, uint32_t pbkdf_iterations, char * digits, size_t capacity, size_t * length) {
    (void)core; (void)pbkdf_iterations; (void)digits; (void)capacity; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_open_short_code_window(cpb_core * core, uint64_t now, uint32_t window_seconds, const uint8_t * proposed_display_name, size_t name_length) {
    (void)core; (void)now; (void)window_seconds; (void)proposed_display_name; (void)name_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_close_short_code_window(cpb_core * core, uint64_t now) {
    (void)core; (void)now; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_enter_short_code(cpb_core * core, uint64_t now, uint32_t valid_seconds, const char * digits, size_t length, uint32_t * code_id) {
    (void)core; (void)now; (void)valid_seconds; (void)digits; (void)length; (void)code_id; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_revoke_bootstrapping_code(cpb_core * core, uint64_t now, uint32_t code_id) {
    (void)core; (void)now; (void)code_id; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_memory_size(const cpb_tool_config * config, size_t * size) {
    return stub_memory_size(config, size);
}

cpb_status cpb_tool_init(cpb_tool ** tool, void * memory, size_t memory_size, const cpb_tool_config * config) {
    return stub_init((void **)tool, memory, memory_size, config);
}

cpb_status cpb_tool_wipe(cpb_tool * tool) {
    return stub_wipe(tool);
}

cpb_status cpb_tool_set_diagnostics_mode(cpb_tool * tool, cpb_diagnostics_mode mode) {
    (void)tool; (void)mode; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_add_entropy(cpb_tool * tool, const uint8_t * bytes, size_t length) {
    (void)tool; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_load_record(cpb_tool * tool, cpb_record_kind record_kind, uint32_t record_index, uint64_t record_length, uint64_t offset, const uint8_t * bytes, size_t length) {
    (void)tool; (void)record_kind; (void)record_index; (void)record_length; (void)offset; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_set_external_owner_keys(cpb_tool * tool, const uint8_t * owner_key, size_t owner_key_length, const uint8_t * next_owner_key, size_t next_owner_key_length) {
    (void)tool; (void)owner_key; (void)owner_key_length; (void)next_owner_key; (void)next_owner_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_set_external_next_owner_key(cpb_tool * tool, const uint8_t * public_key, size_t length) {
    (void)tool; (void)public_key; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_poll_signature_request(cpb_tool * tool, cpb_signature_request * request) {
    (void)tool; (void)request; return CPB_STATUS_EMPTY;
}

cpb_status cpb_tool_supply_signature(cpb_tool * tool, uint32_t request_id, const uint8_t * signature, size_t length) {
    (void)tool; (void)request_id; (void)signature; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_cancel_signature_request(cpb_tool * tool, uint32_t request_id) {
    (void)tool; (void)request_id; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_poll_key_erasure(cpb_tool * tool, cpb_key_erasure_request * request) {
    (void)tool; (void)request; return CPB_STATUS_EMPTY;
}

cpb_status cpb_tool_confirm_key_erasure(cpb_tool * tool, uint32_t request_id, cpb_status result, int32_t underlying_code) {
    (void)tool; (void)request_id; (void)result; (void)underlying_code; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_create_group(cpb_tool * tool, const uint8_t * host_device_key, size_t length, const uint8_t * host_display_name, size_t name_length) {
    (void)tool; (void)host_device_key; (void)length; (void)host_display_name; (void)name_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_get_group(const cpb_tool * tool, cpb_group_binding * group) {
    (void)tool; (void)group; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_begin(cpb_tool * tool, cpb_draft_kind kind) {
    (void)tool; (void)kind; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_add_member(cpb_tool * tool, const uint8_t * device_key, size_t key_length, const uint8_t * display_name, size_t name_length, uint16_t * line_index) {
    (void)tool; (void)device_key; (void)key_length; (void)display_name; (void)name_length; (void)line_index; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_remove_member(cpb_tool * tool, const cpb_key_reference * device) {
    (void)tool; (void)device; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_find_member(const cpb_tool * tool, const cpb_key_reference * device, uint16_t * line_index) {
    (void)tool; (void)device; (void)line_index; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_set_permissions(cpb_tool * tool, uint16_t sender_line, uint16_t first_receiver_line, uint16_t receiver_count, bool allowed) {
    (void)tool; (void)sender_line; (void)first_receiver_line; (void)receiver_count; (void)allowed; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_set_host(cpb_tool * tool, uint16_t host_line, uint32_t host_max_members) {
    (void)tool; (void)host_line; (void)host_max_members; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_set_session_lifetime(cpb_tool * tool, uint32_t seconds) {
    (void)tool; (void)seconds; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_draft_set_group_name(cpb_tool * tool, const uint8_t * display_name, size_t name_length) {
    (void)tool; (void)display_name; (void)name_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_approve_draft(cpb_tool * tool) {
    (void)tool; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_update_owner_key(cpb_tool * tool) {
    (void)tool; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_close_group(cpb_tool * tool) {
    (void)tool; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_release_alternate_group_state(cpb_tool * tool) {
    (void)tool; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_give_owner_key_update(cpb_tool * tool, const uint8_t * bytes, size_t length) {
    (void)tool; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_request_admission_requests(cpb_tool * tool) {
    (void)tool; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_receive(cpb_tool * tool, const cpb_transport_address * from, const uint8_t * bytes, size_t length) {
    (void)tool; (void)from; (void)bytes; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_poll_transmit(cpb_tool * tool, cpb_transmit * transmit) {
    (void)tool; (void)transmit; return CPB_STATUS_EMPTY;
}

cpb_status cpb_tool_poll_store(cpb_tool * tool, cpb_store * store) {
    (void)tool; (void)store; return CPB_STATUS_EMPTY;
}

cpb_status cpb_tool_confirm_store(cpb_tool * tool, uint32_t store_id, cpb_status result, int32_t underlying_code) {
    (void)tool; (void)store_id; (void)result; (void)underlying_code; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_tool_poll_event(cpb_tool * tool, cpb_tool_event * event) {
    (void)tool; (void)event; return CPB_STATUS_EMPTY;
}

cpb_status cpb_tool_poll_log(cpb_tool * tool, cpb_log_record * record) {
    (void)tool; (void)record; return CPB_STATUS_EMPTY;
}

cpb_status cpb_tool_last_error(const cpb_tool * tool, cpb_log_record * record) {
    (void)tool; (void)record; return CPB_STATUS_NOT_BUILT;
}
