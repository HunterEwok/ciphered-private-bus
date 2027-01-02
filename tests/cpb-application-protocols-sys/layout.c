/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/* Written by tools/make_ffi.py from include/cpb_application_protocols.toml; do not edit by hand. */

#include <stddef.h>
#include <stdio.h>

#include "cpb_application_protocols.h"

#define SIZE(type) \
    printf("const _: () = assert!(size_of::<" #type ">() == %zu);\n", sizeof(type))
#define ALIGN(type) \
    printf("const _: () = assert!(align_of::<" #type ">() == %zu);\n", _Alignof(type))
#define OFFSET(type, field) \
    printf("const _: () = assert!(offset_of!(" #type ", " #field ") == %zu);\n", \
           offsetof(type, field))

int main(void) {
    SIZE(cpb_exchange_id);
    ALIGN(cpb_exchange_id);
    OFFSET(cpb_exchange_id, boot_count);
    OFFSET(cpb_exchange_id, exchange_number);
    SIZE(cpb_transfer_name);
    ALIGN(cpb_transfer_name);
    OFFSET(cpb_transfer_name, boot_count);
    OFFSET(cpb_transfer_name, group_state_number);
    OFFSET(cpb_transfer_name, transfer_number);
    SIZE(cpb_protocols_limits);
    ALIGN(cpb_protocols_limits);
    OFFSET(cpb_protocols_limits, max_exchanges);
    OFFSET(cpb_protocols_limits, longest_request_sent);
    OFFSET(cpb_protocols_limits, max_outgoing_messages);
    OFFSET(cpb_protocols_limits, longest_message_sent);
    OFFSET(cpb_protocols_limits, max_incoming_messages);
    OFFSET(cpb_protocols_limits, longest_message_taken);
    OFFSET(cpb_protocols_limits, max_messages_per_sender);
    OFFSET(cpb_protocols_limits, max_request_records);
    OFFSET(cpb_protocols_limits, max_request_sources);
    OFFSET(cpb_protocols_limits, max_remembered_transfers);
    OFFSET(cpb_protocols_limits, max_protocols);
    OFFSET(cpb_protocols_limits, max_exceptions);
    OFFSET(cpb_protocols_limits, max_log_records);
    SIZE(cpb_protocols_config);
    ALIGN(cpb_protocols_config);
    OFFSET(cpb_protocols_config, struct_size);
    OFFSET(cpb_protocols_config, limits);
    OFFSET(cpb_protocols_config, max_open_transfers);
    OFFSET(cpb_protocols_config, receive_window);
    SIZE(cpb_protocol_definition);
    ALIGN(cpb_protocol_definition);
    OFFSET(cpb_protocol_definition, struct_size);
    OFFSET(cpb_protocol_definition, number);
    OFFSET(cpb_protocol_definition, form);
    OFFSET(cpb_protocol_definition, private_name);
    OFFSET(cpb_protocol_definition, longest_request);
    OFFSET(cpb_protocol_definition, longest_response);
    OFFSET(cpb_protocol_definition, mode);
    OFFSET(cpb_protocol_definition, mode_of_request);
    OFFSET(cpb_protocol_definition, mode_context);
    OFFSET(cpb_protocol_definition, notifications);
    OFFSET(cpb_protocol_definition, longest_notification);
    OFFSET(cpb_protocol_definition, longest_transfer);
    SIZE(cpb_exchange_cause);
    ALIGN(cpb_exchange_cause);
    OFFSET(cpb_exchange_cause, kind);
    OFFSET(cpb_exchange_cause, end_reason);
    OFFSET(cpb_exchange_cause, core_status);
    SIZE(cpb_unknown_outcome);
    ALIGN(cpb_unknown_outcome);
    OFFSET(cpb_unknown_outcome, struct_size);
    OFFSET(cpb_unknown_outcome, copies);
    OFFSET(cpb_unknown_outcome, cause);
    SIZE(cpb_device_description);
    ALIGN(cpb_device_description);
    OFFSET(cpb_device_description, manufacturer);
    OFFSET(cpb_device_description, model);
    OFFSET(cpb_device_description, software_version);
    OFFSET(cpb_device_description, entries);
    OFFSET(cpb_device_description, entry_count);
    OFFSET(cpb_device_description, appearance);
    OFFSET(cpb_device_description, os_name);
    OFFSET(cpb_device_description, os_version);
    SIZE(cpb_protocol_entry);
    ALIGN(cpb_protocol_entry);
    OFFSET(cpb_protocol_entry, struct_size);
    OFFSET(cpb_protocol_entry, number);
    OFFSET(cpb_protocol_entry, max_transfer_length);
    OFFSET(cpb_protocol_entry, private_name);
    SIZE(cpb_protocols_exchange_ended);
    ALIGN(cpb_protocols_exchange_ended);
    OFFSET(cpb_protocols_exchange_ended, outcome);
    OFFSET(cpb_protocols_exchange_ended, cause);
    OFFSET(cpb_protocols_exchange_ended, response);
    OFFSET(cpb_protocols_exchange_ended, round_trip_time_known);
    OFFSET(cpb_protocols_exchange_ended, round_trip_time);
    OFFSET(cpb_protocols_exchange_ended, description);
    OFFSET(cpb_protocols_exchange_ended, receipt);
    OFFSET(cpb_protocols_exchange_ended, error_code);
    OFFSET(cpb_protocols_exchange_ended, execution);
    OFFSET(cpb_protocols_exchange_ended, diagnostic);
    SIZE(cpb_protocols_request);
    ALIGN(cpb_protocols_request);
    OFFSET(cpb_protocols_request, request);
    OFFSET(cpb_protocols_request, mode);
    OFFSET(cpb_protocols_request, max_response_length);
    OFFSET(cpb_protocols_request, body);
    SIZE(cpb_protocols_notification);
    ALIGN(cpb_protocols_notification);
    OFFSET(cpb_protocols_notification, body);
    SIZE(cpb_protocols_event);
    ALIGN(cpb_protocols_event);
    OFFSET(cpb_protocols_event, struct_size);
    OFFSET(cpb_protocols_event, kind);
    OFFSET(cpb_protocols_event, device);
    OFFSET(cpb_protocols_event, protocol);
    OFFSET(cpb_protocols_event, exchange);
    OFFSET(cpb_protocols_event, detail);
    SIZE(cpb_protocols_log_record);
    ALIGN(cpb_protocols_log_record);
    OFFSET(cpb_protocols_log_record, struct_size);
    OFFSET(cpb_protocols_log_record, cause);
    OFFSET(cpb_protocols_log_record, device);
    OFFSET(cpb_protocols_log_record, protocol);
    OFFSET(cpb_protocols_log_record, exchange_known);
    OFFSET(cpb_protocols_log_record, exchange);
    OFFSET(cpb_protocols_log_record, error_code);
    OFFSET(cpb_protocols_log_record, core_status);
    OFFSET(cpb_protocols_log_record, time);
    OFFSET(cpb_protocols_log_record, dropped_before);
    SIZE(cpb_object_hash);
    ALIGN(cpb_object_hash);
    OFFSET(cpb_object_hash, length);
    OFFSET(cpb_object_hash, bytes);
    SIZE(cpb_object_offer);
    ALIGN(cpb_object_offer);
    OFFSET(cpb_object_offer, struct_size);
    OFFSET(cpb_object_offer, object);
    OFFSET(cpb_object_offer, object_length);
    OFFSET(cpb_object_offer, name);
    OFFSET(cpb_object_offer, media_type);
    SIZE(cpb_object_request);
    ALIGN(cpb_object_request);
    OFFSET(cpb_object_request, struct_size);
    OFFSET(cpb_object_request, operation);
    OFFSET(cpb_object_request, object);
    OFFSET(cpb_object_request, object_length);
    OFFSET(cpb_object_request, name);
    OFFSET(cpb_object_request, media_type);
    OFFSET(cpb_object_request, offset);
    OFFSET(cpb_object_request, longest_data);
    OFFSET(cpb_object_request, result);
    SIZE(cpb_object_reading_state);
    ALIGN(cpb_object_reading_state);
    OFFSET(cpb_object_reading_state, struct_size);
    OFFSET(cpb_object_reading_state, object);
    OFFSET(cpb_object_reading_state, object_length_known);
    OFFSET(cpb_object_reading_state, object_length);
    OFFSET(cpb_object_reading_state, offset);
    SIZE(cpb_object_reading_step);
    ALIGN(cpb_object_reading_step);
    OFFSET(cpb_object_reading_step, struct_size);
    OFFSET(cpb_object_reading_step, kind);
    OFFSET(cpb_object_reading_step, offset);
    OFFSET(cpb_object_reading_step, data);
    OFFSET(cpb_object_reading_step, object_length);
    OFFSET(cpb_object_reading_step, error_code);
    SIZE(cpb_application_data);
    ALIGN(cpb_application_data);
    OFFSET(cpb_application_data, struct_size);
    OFFSET(cpb_application_data, salt);
    OFFSET(cpb_application_data, entries);
    OFFSET(cpb_application_data, entry_count);
    SIZE(cpb_application_data_entry);
    ALIGN(cpb_application_data_entry);
    OFFSET(cpb_application_data_entry, struct_size);
    OFFSET(cpb_application_data_entry, name);
    OFFSET(cpb_application_data_entry, value);
    SIZE(cpb_protocols_event_detail);
    ALIGN(cpb_protocols_event_detail);
    OFFSET(cpb_protocols_event_detail, exchange_ended);
    OFFSET(cpb_protocols_event_detail, request);
    OFFSET(cpb_protocols_event_detail, notification);
    OFFSET(cpb_protocols_event_detail, description);
    SIZE(cpb_protocols_status);
    SIZE(cpb_application_protocol);
    SIZE(cpb_protocol_form);
    SIZE(cpb_request_mode);
    SIZE(cpb_notifications_taken);
    SIZE(cpb_exchange_outcome);
    SIZE(cpb_exchange_error_code);
    SIZE(cpb_request_execution);
    SIZE(cpb_transfer_receipt);
    SIZE(cpb_exchange_cause_kind);
    SIZE(cpb_protocols_event_kind);
    SIZE(cpb_protocols_log_cause);
    SIZE(cpb_object_transfer_error);
    SIZE(cpb_object_operation);
    SIZE(cpb_object_offer_answer);
    SIZE(cpb_object_result);
    SIZE(cpb_object_reading_step_kind);
    SIZE(cpb_application_data_state);
    SIZE(cpb_mode_of_request);
    return 0;
}
