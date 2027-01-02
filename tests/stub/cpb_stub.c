/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/* Written by tools/make_ffi.py from docs/spec/api.toml; do not edit by hand. */

/*
 * A library of include/cpb.h that does nothing on the bus: it makes objects, gives nothing from
 * its poll functions and answers every other call with CPB_STATUS_NOT_BUILT. The conformance suite
 * runs its simulator on it while no implementation is given; a test of the bus fails on it.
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
    case CPB_STATUS_NOT_IN_SUITE: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_RECORD_TOO_NEW: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_PEER_KEY_REVOKED: return CPB_ERROR_CLASS_RETRY_LATER;
    case CPB_STATUS_PEER_KEY_COPIED: return CPB_ERROR_CLASS_UNRECOVERABLE;
    case CPB_STATUS_SHORT_CODE_WINDOW_CLOSED: return CPB_ERROR_CLASS_NEEDS_PERSON;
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
    case CPB_STATUS_NOT_IN_SUITE: return "CPB_STATUS_NOT_IN_SUITE";
    case CPB_STATUS_RECORD_TOO_NEW: return "CPB_STATUS_RECORD_TOO_NEW";
    case CPB_STATUS_PEER_KEY_REVOKED: return "CPB_STATUS_PEER_KEY_REVOKED";
    case CPB_STATUS_PEER_KEY_COPIED: return "CPB_STATUS_PEER_KEY_COPIED";
    case CPB_STATUS_SHORT_CODE_WINDOW_CLOSED: return "CPB_STATUS_SHORT_CODE_WINDOW_CLOSED";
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

const char *cpb_status_text(cpb_status status) {
    return stub_status_text(status);
}

cpb_status cpb_describe_log_record(const cpb_log_record * record, char * text, size_t capacity, size_t * length) {
    (void)record; (void)text; (void)capacity; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_make_owner_key_pair(cpb_cipher_suite cipher_suite, const uint8_t * random_bytes, size_t random_length, uint8_t * private_key, size_t private_key_capacity, size_t * private_key_length, uint8_t * public_key, size_t public_key_capacity, size_t * public_key_length) {
    (void)cipher_suite; (void)random_bytes; (void)random_length; (void)private_key; (void)private_key_capacity; (void)private_key_length; (void)public_key; (void)public_key_capacity; (void)public_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_make_owner_key_pair_from_seed(cpb_cipher_suite cipher_suite, const uint8_t * seed, size_t seed_length, uint8_t * private_key, size_t private_key_capacity, size_t * private_key_length, uint8_t * public_key, size_t public_key_capacity, size_t * public_key_length) {
    (void)cipher_suite; (void)seed; (void)seed_length; (void)private_key; (void)private_key_capacity; (void)private_key_length; (void)public_key; (void)public_key_capacity; (void)public_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_sign_with_owner_key(cpb_cipher_suite cipher_suite, const uint8_t * private_key, size_t private_key_length, const uint8_t * random_bytes, size_t random_length, const uint8_t * content, size_t content_length, uint8_t * signature, size_t signature_capacity, size_t * signature_length) {
    (void)cipher_suite; (void)private_key; (void)private_key_length; (void)random_bytes; (void)random_length; (void)content; (void)content_length; (void)signature; (void)signature_capacity; (void)signature_length; return CPB_STATUS_NOT_BUILT;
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

cpb_status cpb_core_set_code_note(cpb_core * core, uint32_t code_id, const uint8_t * note, size_t length) {
    (void)core; (void)code_id; (void)note; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_create_group(cpb_core * core, cpb_cipher_suite cipher_suite, const uint8_t * confirming_key, size_t confirming_key_length, const uint8_t * recovery_key, size_t recovery_key_length) {
    (void)core; (void)cipher_suite; (void)confirming_key; (void)confirming_key_length; (void)recovery_key; (void)recovery_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_take_group_copy(cpb_core * core, uint64_t now, uint64_t copy_length, uint64_t offset, const uint8_t * bytes, size_t length, const uint8_t * recovery_key, size_t recovery_key_length) {
    (void)core; (void)now; (void)copy_length; (void)offset; (void)bytes; (void)length; (void)recovery_key; (void)recovery_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_admission_request(const cpb_core * core, uint32_t position, cpb_admission_request * request) {
    (void)core; (void)position; (void)request; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_drop_admission_request(cpb_core * core, const uint8_t * code_number, size_t length) {
    (void)core; (void)code_number; (void)length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_begin(cpb_core * core) {
    (void)core; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_add_member(cpb_core * core, const uint8_t * code_number, size_t code_number_length, const uint8_t * display_name, size_t name_length, uint16_t * line_index) {
    (void)core; (void)code_number; (void)code_number_length; (void)display_name; (void)name_length; (void)line_index; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_remove_member(cpb_core * core, const cpb_key_reference * device) {
    (void)core; (void)device; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_group_state(const cpb_core * core, cpb_group_state_source source, cpb_group_state * group_state) {
    (void)core; (void)source; (void)group_state; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_group_state_line(const cpb_core * core, cpb_group_state_source source, uint16_t line_index, cpb_group_state_line * line) {
    (void)core; (void)source; (void)line_index; (void)line; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_get_permissions(const cpb_core * core, cpb_group_state_source source, uint16_t sender_line, uint16_t first_receiver_line, cpb_permission_run * run) {
    (void)core; (void)source; (void)sender_line; (void)first_receiver_line; (void)run; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_find_member(const cpb_core * core, const cpb_key_reference * device, uint16_t * line_index) {
    (void)core; (void)device; (void)line_index; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_set_permissions(cpb_core * core, uint16_t sender_line, uint16_t first_receiver_line, uint16_t receiver_count, bool allowed) {
    (void)core; (void)sender_line; (void)first_receiver_line; (void)receiver_count; (void)allowed; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_set_session_lifetime(cpb_core * core, uint32_t seconds) {
    (void)core; (void)seconds; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_set_group_name(cpb_core * core, const uint8_t * display_name, size_t name_length) {
    (void)core; (void)display_name; (void)name_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_draft_set_application_data_hash(cpb_core * core, const uint8_t * hash, size_t hash_length) {
    (void)core; (void)hash; (void)hash_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_approve_draft(cpb_core * core, uint64_t now, const uint8_t * owner_key, size_t owner_key_length) {
    (void)core; (void)now; (void)owner_key; (void)owner_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_update_owner_key(cpb_core * core, uint64_t now, const uint8_t * recovery_key, size_t recovery_key_length, const uint8_t * new_recovery_key, size_t new_recovery_key_length) {
    (void)core; (void)now; (void)recovery_key; (void)recovery_key_length; (void)new_recovery_key; (void)new_recovery_key_length; return CPB_STATUS_NOT_BUILT;
}

cpb_status cpb_core_sign_group_closure(cpb_core * core, const uint8_t * recovery_key, size_t recovery_key_length) {
    (void)core; (void)recovery_key; (void)recovery_key_length; return CPB_STATUS_NOT_BUILT;
}
