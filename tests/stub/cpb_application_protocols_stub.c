/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/* Written by tools/make_ffi.py from include/cpb_application_protocols.toml; do not edit by hand. */

/*
 * A library of include/cpb_application_protocols.h that does nothing on the bus: it makes objects,
 * gives nothing from its poll functions and answers every other call with
 * CPB_PROTOCOLS_STATUS_CORE_REFUSED. The conformance suite runs its simulator on it while no
 * implementation is given; a test of the bus fails on it.
 */

#include <stdint.h>
#include <string.h>

#include "cpb_application_protocols.h"

/* The mark the stub writes at the start of the memory of an object it made. */
#define STUB_MARK 0x53545542u
#define STUB_WIPED 0u

typedef struct stub_object {
    uint32_t mark;
} stub_object;

static cpb_protocols_status stub_memory_size(const void *config, size_t *size) {
    if (config == NULL || size == NULL) {
        return CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    }
    *size = sizeof(stub_object);
    return CPB_PROTOCOLS_STATUS_OK;
}

static cpb_protocols_status stub_init(void **object, void *memory, size_t memory_size, const void *config) {
    if (object == NULL || memory == NULL || config == NULL) {
        return CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    }
    if ((uintptr_t)memory % CPB_MEMORY_ALIGNMENT != 0u) {
        return CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY;
    }
    if (memory_size < sizeof(stub_object)) {
        return CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL;
    }
    ((stub_object *)memory)->mark = STUB_MARK;
    *object = memory;
    return CPB_PROTOCOLS_STATUS_OK;
}

static cpb_protocols_status stub_wipe(void *object) {
    if (object == NULL) {
        return CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    }
    if (((stub_object *)object)->mark != STUB_MARK) {
        return CPB_PROTOCOLS_STATUS_WRONG_STATE;
    }
    ((stub_object *)object)->mark = STUB_WIPED;
    return CPB_PROTOCOLS_STATUS_OK;
}

static const char *stub_status_text(cpb_protocols_status status) {
    switch (status) {
    case CPB_PROTOCOLS_STATUS_OK: return "CPB_PROTOCOLS_STATUS_OK";
    case CPB_PROTOCOLS_STATUS_EMPTY: return "CPB_PROTOCOLS_STATUS_EMPTY";
    case CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT: return "CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT";
    case CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL: return "CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL";
    case CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY: return "CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY";
    case CPB_PROTOCOLS_STATUS_WRONG_STATE: return "CPB_PROTOCOLS_STATUS_WRONG_STATE";
    case CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL: return "CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL";
    case CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL: return "CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL";
    case CPB_PROTOCOLS_STATUS_INVALID_DEFINITION: return "CPB_PROTOCOLS_STATUS_INVALID_DEFINITION";
    case CPB_PROTOCOLS_STATUS_TOO_LONG: return "CPB_PROTOCOLS_STATUS_TOO_LONG";
    case CPB_PROTOCOLS_STATUS_NO_ROOM: return "CPB_PROTOCOLS_STATUS_NO_ROOM";
    case CPB_PROTOCOLS_STATUS_NOT_HELD: return "CPB_PROTOCOLS_STATUS_NOT_HELD";
    case CPB_PROTOCOLS_STATUS_STILL_SENDING: return "CPB_PROTOCOLS_STATUS_STILL_SENDING";
    case CPB_PROTOCOLS_STATUS_ALREADY_DECIDED: return "CPB_PROTOCOLS_STATUS_ALREADY_DECIDED";
    case CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE: return "CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE";
    case CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED: return "CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED";
    case CPB_PROTOCOLS_STATUS_NOT_READY: return "CPB_PROTOCOLS_STATUS_NOT_READY";
    case CPB_PROTOCOLS_STATUS_NO_PEER_SESSION: return "CPB_PROTOCOLS_STATUS_NO_PEER_SESSION";
    case CPB_PROTOCOLS_STATUS_SUSPENDED: return "CPB_PROTOCOLS_STATUS_SUSPENDED";
    case CPB_PROTOCOLS_STATUS_PEER_SUSPENDED: return "CPB_PROTOCOLS_STATUS_PEER_SUSPENDED";
    case CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED: return "CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED";
    case CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED: return "CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED";
    case CPB_PROTOCOLS_STATUS_NOT_PERMITTED: return "CPB_PROTOCOLS_STATUS_NOT_PERMITTED";
    case CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED: return "CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED";
    case CPB_PROTOCOLS_STATUS_CORE_BUSY: return "CPB_PROTOCOLS_STATUS_CORE_BUSY";
    case CPB_PROTOCOLS_STATUS_CORE_REFUSED: return "CPB_PROTOCOLS_STATUS_CORE_REFUSED";
    case CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT: return "CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT";
    case CPB_PROTOCOLS_STATUS_NOT_HOST: return "CPB_PROTOCOLS_STATUS_NOT_HOST";
    default: return "unknown status";
    }
}

uint32_t cpb_protocols_api_version(void) {
    return CPB_PROTOCOLS_API_VERSION;
}

const char *cpb_protocols_status_text(cpb_protocols_status status) {
    return stub_status_text(status);
}

bool cpb_protocols_status_may_pass(cpb_protocols_status status) {
    (void)status; return false;
}

const char *cpb_exchange_error_name(uint16_t error_code) {
    (void)error_code; return "";
}

cpb_protocols_status cpb_protocols_memory_size(const cpb_protocols_config * config, size_t * size) {
    return stub_memory_size(config, size);
}

cpb_protocols_status cpb_protocols_init(cpb_protocols ** protocols, void * memory, size_t memory_size, const cpb_protocols_config * config, cpb_core * core) {
    return core == NULL ? CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT
                        : stub_init((void **)protocols, memory, memory_size, config);
}

cpb_protocols_status cpb_protocols_wipe(cpb_protocols * protocols) {
    return stub_wipe(protocols);
}

cpb_protocols_status cpb_protocols_last_core_status(const cpb_protocols * protocols, cpb_status * core_status) {
    (void)protocols; (void)core_status; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_define_protocol(cpb_protocols * protocols, cpb_core * core, const cpb_protocol_definition * definition) {
    (void)protocols; (void)core; (void)definition; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_set_taken_from(cpb_protocols * protocols, uint16_t protocol, const cpb_key_reference * device, bool taken) {
    (void)protocols; (void)protocol; (void)device; (void)taken; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_set_diagnostics_mode(cpb_protocols * protocols, cpb_diagnostics_mode mode) {
    (void)protocols; (void)mode; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_forget_device(cpb_protocols * protocols, cpb_core * core, const cpb_key_reference * device) {
    (void)protocols; (void)core; (void)device; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_handle_event(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_event * event, bool * taken) {
    (void)protocols; (void)core; (void)now; (void)event; (void)taken; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_advance(cpb_protocols * protocols, cpb_core * core, uint64_t now) {
    (void)protocols; (void)core; (void)now; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_poll_event(cpb_protocols * protocols, cpb_protocols_event * event) {
    (void)protocols; (void)event; return CPB_PROTOCOLS_STATUS_EMPTY;
}

cpb_protocols_status cpb_protocols_poll_log(cpb_protocols * protocols, cpb_protocols_log_record * record) {
    (void)protocols; (void)record; return CPB_PROTOCOLS_STATUS_EMPTY;
}

cpb_protocols_status cpb_describe_protocols_log_record(const cpb_protocols_log_record * record, char * text, size_t capacity, size_t * length) {
    (void)record; (void)text; (void)capacity; (void)length; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_request(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * responder, uint16_t protocol, uint32_t max_response_length, const uint8_t * body, size_t length, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)responder; (void)protocol; (void)max_response_length; (void)body; (void)length; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_repeat_request(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_exchange_id * exchange, uint32_t * copies) {
    (void)protocols; (void)core; (void)now; (void)exchange; (void)copies; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_stop_waiting(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_exchange_id * exchange, cpb_unknown_outcome * unknown) {
    (void)protocols; (void)core; (void)now; (void)exchange; (void)unknown; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_get_request_message(const cpb_protocols * protocols, const cpb_exchange_id * exchange, cpb_bytes * message) {
    (void)protocols; (void)exchange; (void)message; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_resume_request(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * responder, uint16_t protocol, const uint8_t * message, size_t length, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)responder; (void)protocol; (void)message; (void)length; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_get_longest_request_body(const cpb_protocols * protocols, size_t * length) {
    (void)protocols; (void)length; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_get_request_body(const cpb_protocols * protocols, uint64_t request, cpb_bytes * body) {
    (void)protocols; (void)request; (void)body; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_response(cpb_protocols * protocols, cpb_core * core, uint64_t now, uint64_t request, const uint8_t * body, size_t length, bool * taken) {
    (void)protocols; (void)core; (void)now; (void)request; (void)body; (void)length; (void)taken; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_error(cpb_protocols * protocols, cpb_core * core, uint64_t now, uint64_t request, uint16_t error_code, const char * cause) {
    (void)protocols; (void)core; (void)now; (void)request; (void)error_code; (void)cause; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_notification(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * receiver, uint16_t protocol, const uint8_t * body, size_t length, cpb_exchange_id * notification) {
    (void)protocols; (void)core; (void)now; (void)receiver; (void)protocol; (void)body; (void)length; (void)notification; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_repeat_notification(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_exchange_id * notification) {
    (void)protocols; (void)core; (void)now; (void)notification; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_define_echo(cpb_protocols * protocols, cpb_core * core, bool answers) {
    (void)protocols; (void)core; (void)answers; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_echo(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * responder, const uint8_t * data, size_t length, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)responder; (void)data; (void)length; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_define_device_description(cpb_protocols * protocols, cpb_core * core, bool answers, uint32_t longest_response, cpb_notifications_taken notifications, uint32_t longest_notification) {
    (void)protocols; (void)core; (void)answers; (void)longest_response; (void)notifications; (void)longest_notification; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_set_description_texts(cpb_protocols * protocols, const char * manufacturer, const char * model, const char * software_version) {
    (void)protocols; (void)manufacturer; (void)model; (void)software_version; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_set_device_kind(cpb_protocols * protocols, uint16_t appearance, const char * os_name, const char * os_version) {
    (void)protocols; (void)appearance; (void)os_name; (void)os_version; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_request_description(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * responder, uint32_t max_response_length, const uint16_t * asked, size_t asked_count, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)responder; (void)max_response_length; (void)asked; (void)asked_count; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_description(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * receiver, cpb_exchange_id * notification) {
    (void)protocols; (void)core; (void)now; (void)receiver; (void)notification; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_get_protocol_entry(const cpb_device_description * description, uint32_t position, cpb_protocol_entry * entry) {
    (void)description; (void)position; (void)entry; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_define_transfer_receipt(cpb_protocols * protocols, cpb_core * core, bool answers) {
    (void)protocols; (void)core; (void)answers; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_open_transfer(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * receiver, uint32_t max_transfer_length, uint16_t protocol, cpb_transfer_name * transfer) {
    (void)protocols; (void)core; (void)now; (void)receiver; (void)max_transfer_length; (void)protocol; (void)transfer; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_get_notification_transfer(const cpb_protocols * protocols, const cpb_exchange_id * notification, cpb_transfer_name * transfer) {
    (void)protocols; (void)notification; (void)transfer; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_request_receipt(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * receiver, const cpb_transfer_name * transfer, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)receiver; (void)transfer; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_discard_transfer(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * sender, uint32_t transfer_number) {
    (void)protocols; (void)core; (void)now; (void)sender; (void)transfer_number; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

size_t cpb_object_hasher_size(void) {
    return sizeof(stub_object);
}

cpb_protocols_status cpb_object_hasher_init(cpb_object_hasher ** hasher, void * memory, size_t memory_size, cpb_cipher_suite cipher_suite) {
    (void)hasher; (void)memory; (void)memory_size; (void)cipher_suite; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_hasher_update(cpb_object_hasher * hasher, const uint8_t * content, size_t length) {
    (void)hasher; (void)content; (void)length; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_hasher_finish(cpb_object_hasher * hasher, cpb_object_hash * object) {
    (void)hasher; (void)object; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_define_object_transfer(cpb_protocols * protocols, cpb_core * core, bool answers, uint32_t longest_response) {
    (void)protocols; (void)core; (void)answers; (void)longest_response; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_object_offer(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * recipient, const cpb_object_offer * offer, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)recipient; (void)offer; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_read_object_offer_answer(const uint8_t * body, size_t length, cpb_object_offer_answer * answer) {
    (void)body; (void)length; (void)answer; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_read_object_request(const cpb_protocols * protocols, uint64_t request, cpb_object_request * object_request) {
    (void)protocols; (void)request; (void)object_request; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_answer_object_offer(cpb_protocols * protocols, cpb_core * core, uint64_t now, uint64_t request, cpb_object_offer_answer answer) {
    (void)protocols; (void)core; (void)now; (void)request; (void)answer; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_object_range(cpb_protocols * protocols, cpb_core * core, uint64_t now, uint64_t request, uint64_t object_length, const uint8_t * data, size_t length, size_t * sent, bool * taken) {
    (void)protocols; (void)core; (void)now; (void)request; (void)object_length; (void)data; (void)length; (void)sent; (void)taken; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_take_object_result(cpb_protocols * protocols, cpb_core * core, uint64_t now, uint64_t request, cpb_object_hash * object, cpb_object_result * result) {
    (void)protocols; (void)core; (void)now; (void)request; (void)object; (void)result; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_object_result(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * source, const cpb_object_hash * object, cpb_object_result result, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)source; (void)object; (void)result; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

uint32_t cpb_object_range_length(uint32_t data_packets) {
    (void)data_packets; return 0u;
}

size_t cpb_object_reading_size(void) {
    return sizeof(stub_object);
}

cpb_protocols_status cpb_object_reading_init(cpb_object_reading ** reading, void * memory, size_t memory_size, cpb_protocols * protocols, cpb_core * core, const cpb_object_hash * object, uint64_t greatest_length, const uint64_t * object_length) {
    (void)reading; (void)memory; (void)memory_size; (void)protocols; (void)core; (void)object; (void)greatest_length; (void)object_length; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_reading_init_application_data(cpb_object_reading ** reading, void * memory, size_t memory_size, cpb_protocols * protocols, cpb_core * core) {
    (void)reading; (void)memory; (void)memory_size; (void)protocols; (void)core; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_reading_get_state(const cpb_object_reading * reading, cpb_object_reading_state * state) {
    (void)reading; (void)state; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_reading_take_stored(cpb_object_reading * reading, const uint8_t * data, size_t length, cpb_object_reading_step * step) {
    (void)reading; (void)data; (void)length; (void)step; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_reading_ask(cpb_object_reading * reading, cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * source, uint32_t length, cpb_exchange_id * exchange) {
    (void)reading; (void)protocols; (void)core; (void)now; (void)source; (void)length; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_reading_take(cpb_object_reading * reading, const cpb_protocols_event * event, cpb_object_reading_step * step) {
    (void)reading; (void)event; (void)step; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_object_reading_wipe(cpb_object_reading * reading) {
    (void)reading; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_read_application_data(const uint8_t * bytes, size_t length, cpb_application_data * data) {
    (void)bytes; (void)length; (void)data; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_get_application_data_entry(const cpb_application_data * data, uint32_t position, cpb_application_data_entry * entry) {
    (void)data; (void)position; (void)entry; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_find_application_data_entry(const cpb_application_data * data, const char * name, cpb_application_data_entry * entry) {
    (void)data; (void)name; (void)entry; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_change_application_data(const uint8_t * earlier, size_t earlier_length, const char * name, const cpb_bytes * value, const uint8_t * salt, uint8_t * buffer, size_t capacity, size_t * length) {
    (void)earlier; (void)earlier_length; (void)name; (void)value; (void)salt; (void)buffer; (void)capacity; (void)length; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_get_application_data_state(cpb_protocols * protocols, cpb_core * core, uint64_t now, const uint8_t * held, size_t length, cpb_application_data_state * state, cpb_application_data * data) {
    (void)protocols; (void)core; (void)now; (void)held; (void)length; (void)state; (void)data; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_define_membership_request(cpb_protocols * protocols, cpb_core * core, uint32_t longest_response) {
    (void)protocols; (void)core; (void)longest_response; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_device_code(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * host, const uint8_t * device_code, size_t length, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)host; (void)device_code; (void)length; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_short_code(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * host, const char * digits, size_t length, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)host; (void)digits; (void)length; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_request_code(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * host, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)host; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_request_code_state(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * host, const cpb_exchange_id * code_exchange, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)host; (void)code_exchange; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_read_code_state(const uint8_t * body, size_t length, cpb_code_state * state) {
    (void)body; (void)length; (void)state; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_protocols_send_leave(cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * host, cpb_exchange_id * exchange) {
    (void)protocols; (void)core; (void)now; (void)host; (void)exchange; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

size_t cpb_membership_host_size(uint32_t max_members) {
    (void)max_members; return sizeof(stub_object);
}

cpb_protocols_status cpb_membership_host_init(cpb_membership_host ** host, void * memory, size_t memory_size, const cpb_membership_host_config * config) {
    (void)host; (void)memory; (void)memory_size; (void)config; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_load_record(cpb_membership_host * host, const cpb_key_reference * member, const uint8_t * record, size_t length) {
    (void)host; (void)member; (void)record; (void)length; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_allow(cpb_membership_host * host, const cpb_key_reference * member, bool may_convey, bool may_obtain) {
    (void)host; (void)member; (void)may_convey; (void)may_obtain; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_handle_event(cpb_membership_host * host, cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_event * event, bool * taken) {
    (void)host; (void)protocols; (void)core; (void)now; (void)event; (void)taken; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_take_request(cpb_membership_host * host, cpb_protocols * protocols, cpb_core * core, uint64_t now, uint64_t request) {
    (void)host; (void)protocols; (void)core; (void)now; (void)request; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_poll_record(cpb_membership_host * host, cpb_key_reference * member, uint8_t * record, size_t capacity, size_t * length) {
    (void)host; (void)member; (void)record; (void)capacity; (void)length; return CPB_PROTOCOLS_STATUS_EMPTY;
}

cpb_protocols_status cpb_membership_host_record_stored(cpb_membership_host * host, cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * member, bool stored) {
    (void)host; (void)protocols; (void)core; (void)now; (void)member; (void)stored; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_get_origin(const cpb_membership_host * host, const uint8_t * code_number, size_t length, cpb_code_origin * origin) {
    (void)host; (void)code_number; (void)length; (void)origin; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_poll_notice(cpb_membership_host * host, cpb_membership_notice * notice) {
    (void)host; (void)notice; return CPB_PROTOCOLS_STATUS_EMPTY;
}

cpb_protocols_status cpb_membership_host_keep_member(cpb_membership_host * host, cpb_protocols * protocols, cpb_core * core, uint64_t now, const cpb_key_reference * member) {
    (void)host; (void)protocols; (void)core; (void)now; (void)member; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}

cpb_protocols_status cpb_membership_host_wipe(cpb_membership_host * host) {
    (void)host; return CPB_PROTOCOLS_STATUS_CORE_REFUSED;
}
