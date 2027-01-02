/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/*
 * Compilation test of include/cpb_application_protocols.h, built from
 * include/cpb_application_protocols.toml by .github/scripts/check_api.py; do not edit by hand. CI
 * compiles it with every C compiler it has (.github/scripts/compile_header.sh). The values it
 * expects of the constants are those of docs/spec/application-protocols.md.
 */

#include "cpb_application_protocols.h"
#include "cpb_application_protocols.h" /* the include guard holds */

_Static_assert(CPB_EXCHANGE_HEADER_LENGTH == 9u, "CPB_EXCHANGE_HEADER_LENGTH of the specification");
_Static_assert(CPB_REQUEST_HEADER_LENGTH == 17u, "CPB_REQUEST_HEADER_LENGTH of the specification");
_Static_assert(CPB_MAX_DIAGNOSTIC_LENGTH == 255u, "CPB_MAX_DIAGNOSTIC_LENGTH of the specification");
_Static_assert(CPB_MAX_ECHO_DATA_LENGTH == 1007u, "CPB_MAX_ECHO_DATA_LENGTH of the specification");
_Static_assert(CPB_MAX_DESCRIPTION_TEXT_LENGTH == 128u, "CPB_MAX_DESCRIPTION_TEXT_LENGTH of the specification");
_Static_assert(CPB_APPEARANCE_NOT_STATED == 0u, "CPB_APPEARANCE_NOT_STATED of the specification");
_Static_assert(CPB_MAX_OS_NAME_LENGTH == 32u, "CPB_MAX_OS_NAME_LENGTH of the specification");
_Static_assert(CPB_MAX_OS_VERSION_LENGTH == 32u, "CPB_MAX_OS_VERSION_LENGTH of the specification");
_Static_assert(CPB_MAX_ASKED_PROTOCOLS == 127u, "CPB_MAX_ASKED_PROTOCOLS of the specification");
_Static_assert(CPB_TRANSFER_LENGTH_NOT_STATED == 0u, "CPB_TRANSFER_LENGTH_NOT_STATED of the specification");

_Static_assert(sizeof(cpb_protocols_status) == sizeof(uint32_t), "cpb_protocols_status is 32 bits");
_Static_assert(sizeof(cpb_application_protocol) == sizeof(uint32_t), "cpb_application_protocol is 32 bits");
_Static_assert(sizeof(cpb_protocol_form) == sizeof(uint32_t), "cpb_protocol_form is 32 bits");
_Static_assert(sizeof(cpb_request_mode) == sizeof(uint32_t), "cpb_request_mode is 32 bits");
_Static_assert(sizeof(cpb_notifications_taken) == sizeof(uint32_t), "cpb_notifications_taken is 32 bits");
_Static_assert(sizeof(cpb_exchange_outcome) == sizeof(uint32_t), "cpb_exchange_outcome is 32 bits");
_Static_assert(sizeof(cpb_exchange_error_code) == sizeof(uint32_t), "cpb_exchange_error_code is 32 bits");
_Static_assert(sizeof(cpb_request_execution) == sizeof(uint32_t), "cpb_request_execution is 32 bits");
_Static_assert(sizeof(cpb_transfer_receipt) == sizeof(uint32_t), "cpb_transfer_receipt is 32 bits");
_Static_assert(sizeof(cpb_exchange_cause_kind) == sizeof(uint32_t), "cpb_exchange_cause_kind is 32 bits");
_Static_assert(sizeof(cpb_protocols_event_kind) == sizeof(uint32_t), "cpb_protocols_event_kind is 32 bits");
_Static_assert(sizeof(cpb_protocols_log_cause) == sizeof(uint32_t), "cpb_protocols_log_cause is 32 bits");
_Static_assert(sizeof(cpb_object_transfer_error) == sizeof(uint32_t), "cpb_object_transfer_error is 32 bits");
_Static_assert(sizeof(cpb_object_operation) == sizeof(uint32_t), "cpb_object_operation is 32 bits");
_Static_assert(sizeof(cpb_object_offer_answer) == sizeof(uint32_t), "cpb_object_offer_answer is 32 bits");
_Static_assert(sizeof(cpb_object_result) == sizeof(uint32_t), "cpb_object_result is 32 bits");
_Static_assert(sizeof(cpb_object_reading_step_kind) == sizeof(uint32_t), "cpb_object_reading_step_kind is 32 bits");
_Static_assert(sizeof(cpb_application_data_state) == sizeof(uint32_t), "cpb_application_data_state is 32 bits");
_Static_assert(sizeof(cpb_code_state) == sizeof(uint32_t), "cpb_code_state is 32 bits");
_Static_assert(sizeof(cpb_code_means) == sizeof(uint32_t), "cpb_code_means is 32 bits");
_Static_assert(sizeof(cpb_membership_notice_kind) == sizeof(uint32_t), "cpb_membership_notice_kind is 32 bits");

/* Every function is declared with the parameters of cpb_application_protocols.toml. */
int cpb_application_protocols_header_test(void);
int cpb_application_protocols_header_test(void)
{
    uint32_t (*cpb_protocols_api_version_pointer)(void) = cpb_protocols_api_version;
    (void)cpb_protocols_api_version_pointer;
    const char *(*cpb_protocols_status_text_pointer)(
        cpb_protocols_status) =
        cpb_protocols_status_text;
    (void)cpb_protocols_status_text_pointer;
    bool (*cpb_protocols_status_may_pass_pointer)(
        cpb_protocols_status) =
        cpb_protocols_status_may_pass;
    (void)cpb_protocols_status_may_pass_pointer;
    const char *(*cpb_exchange_error_name_pointer)(uint16_t) = cpb_exchange_error_name;
    (void)cpb_exchange_error_name_pointer;
    cpb_protocols_status (*cpb_protocols_memory_size_pointer)(
        const cpb_protocols_config *, size_t *) =
        cpb_protocols_memory_size;
    (void)cpb_protocols_memory_size_pointer;
    cpb_protocols_status (*cpb_protocols_init_pointer)(
        cpb_protocols **, void *, size_t, const cpb_protocols_config *, cpb_core *) =
        cpb_protocols_init;
    (void)cpb_protocols_init_pointer;
    cpb_protocols_status (*cpb_protocols_wipe_pointer)(cpb_protocols *) = cpb_protocols_wipe;
    (void)cpb_protocols_wipe_pointer;
    cpb_protocols_status (*cpb_protocols_last_core_status_pointer)(
        const cpb_protocols *, cpb_status *) =
        cpb_protocols_last_core_status;
    (void)cpb_protocols_last_core_status_pointer;
    cpb_protocols_status (*cpb_protocols_define_protocol_pointer)(
        cpb_protocols *, cpb_core *, const cpb_protocol_definition *) =
        cpb_protocols_define_protocol;
    (void)cpb_protocols_define_protocol_pointer;
    cpb_protocols_status (*cpb_protocols_set_taken_from_pointer)(
        cpb_protocols *, uint16_t, const cpb_key_reference *, bool) =
        cpb_protocols_set_taken_from;
    (void)cpb_protocols_set_taken_from_pointer;
    cpb_protocols_status (*cpb_protocols_set_diagnostics_mode_pointer)(
        cpb_protocols *, cpb_diagnostics_mode) =
        cpb_protocols_set_diagnostics_mode;
    (void)cpb_protocols_set_diagnostics_mode_pointer;
    cpb_protocols_status (*cpb_protocols_forget_device_pointer)(
        cpb_protocols *, cpb_core *, const cpb_key_reference *) =
        cpb_protocols_forget_device;
    (void)cpb_protocols_forget_device_pointer;
    cpb_protocols_status (*cpb_protocols_handle_event_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_event *, bool *) =
        cpb_protocols_handle_event;
    (void)cpb_protocols_handle_event_pointer;
    cpb_protocols_status (*cpb_protocols_advance_pointer)(
        cpb_protocols *, cpb_core *, uint64_t) =
        cpb_protocols_advance;
    (void)cpb_protocols_advance_pointer;
    cpb_protocols_status (*cpb_protocols_poll_event_pointer)(
        cpb_protocols *, cpb_protocols_event *) =
        cpb_protocols_poll_event;
    (void)cpb_protocols_poll_event_pointer;
    cpb_protocols_status (*cpb_protocols_poll_log_pointer)(
        cpb_protocols *, cpb_protocols_log_record *) =
        cpb_protocols_poll_log;
    (void)cpb_protocols_poll_log_pointer;
    cpb_protocols_status (*cpb_describe_protocols_log_record_pointer)(
        const cpb_protocols_log_record *, char *, size_t, size_t *) =
        cpb_describe_protocols_log_record;
    (void)cpb_describe_protocols_log_record_pointer;
    cpb_protocols_status (*cpb_protocols_send_request_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint16_t, uint32_t, const uint8_t *, size_t, cpb_exchange_id *) =
        cpb_protocols_send_request;
    (void)cpb_protocols_send_request_pointer;
    cpb_protocols_status (*cpb_protocols_repeat_request_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_exchange_id *, uint32_t *) =
        cpb_protocols_repeat_request;
    (void)cpb_protocols_repeat_request_pointer;
    cpb_protocols_status (*cpb_protocols_stop_waiting_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_exchange_id *, cpb_unknown_outcome *) =
        cpb_protocols_stop_waiting;
    (void)cpb_protocols_stop_waiting_pointer;
    cpb_protocols_status (*cpb_protocols_get_request_message_pointer)(
        const cpb_protocols *, const cpb_exchange_id *, cpb_bytes *) =
        cpb_protocols_get_request_message;
    (void)cpb_protocols_get_request_message_pointer;
    cpb_protocols_status (*cpb_protocols_resume_request_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint16_t, const uint8_t *, size_t, cpb_exchange_id *) =
        cpb_protocols_resume_request;
    (void)cpb_protocols_resume_request_pointer;
    cpb_protocols_status (*cpb_protocols_get_longest_request_body_pointer)(
        const cpb_protocols *, size_t *) =
        cpb_protocols_get_longest_request_body;
    (void)cpb_protocols_get_longest_request_body_pointer;
    cpb_protocols_status (*cpb_protocols_get_request_body_pointer)(
        const cpb_protocols *, uint64_t, cpb_bytes *) =
        cpb_protocols_get_request_body;
    (void)cpb_protocols_get_request_body_pointer;
    cpb_protocols_status (*cpb_protocols_send_response_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, uint64_t, const uint8_t *, size_t, bool *) =
        cpb_protocols_send_response;
    (void)cpb_protocols_send_response_pointer;
    cpb_protocols_status (*cpb_protocols_send_error_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, uint64_t, uint16_t, const char *) =
        cpb_protocols_send_error;
    (void)cpb_protocols_send_error_pointer;
    cpb_protocols_status (*cpb_protocols_send_notification_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint16_t, const uint8_t *, size_t, cpb_exchange_id *) =
        cpb_protocols_send_notification;
    (void)cpb_protocols_send_notification_pointer;
    cpb_protocols_status (*cpb_protocols_repeat_notification_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_exchange_id *) =
        cpb_protocols_repeat_notification;
    (void)cpb_protocols_repeat_notification_pointer;
    cpb_protocols_status (*cpb_protocols_define_echo_pointer)(
        cpb_protocols *, cpb_core *, bool) =
        cpb_protocols_define_echo;
    (void)cpb_protocols_define_echo_pointer;
    cpb_protocols_status (*cpb_protocols_send_echo_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const uint8_t *, size_t, cpb_exchange_id *) =
        cpb_protocols_send_echo;
    (void)cpb_protocols_send_echo_pointer;
    cpb_protocols_status (*cpb_protocols_define_device_description_pointer)(
        cpb_protocols *, cpb_core *, bool, uint32_t, cpb_notifications_taken, uint32_t) =
        cpb_protocols_define_device_description;
    (void)cpb_protocols_define_device_description_pointer;
    cpb_protocols_status (*cpb_protocols_set_description_texts_pointer)(
        cpb_protocols *, const char *, const char *, const char *) =
        cpb_protocols_set_description_texts;
    (void)cpb_protocols_set_description_texts_pointer;
    cpb_protocols_status (*cpb_protocols_set_device_kind_pointer)(
        cpb_protocols *, uint16_t, const char *, const char *) =
        cpb_protocols_set_device_kind;
    (void)cpb_protocols_set_device_kind_pointer;
    cpb_protocols_status (*cpb_protocols_request_description_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint32_t, const uint16_t *, size_t, cpb_exchange_id *) =
        cpb_protocols_request_description;
    (void)cpb_protocols_request_description_pointer;
    cpb_protocols_status (*cpb_protocols_send_description_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, cpb_exchange_id *) =
        cpb_protocols_send_description;
    (void)cpb_protocols_send_description_pointer;
    cpb_protocols_status (*cpb_get_protocol_entry_pointer)(
        const cpb_device_description *, uint32_t, cpb_protocol_entry *) =
        cpb_get_protocol_entry;
    (void)cpb_get_protocol_entry_pointer;
    cpb_protocols_status (*cpb_protocols_define_transfer_receipt_pointer)(
        cpb_protocols *, cpb_core *, bool) =
        cpb_protocols_define_transfer_receipt;
    (void)cpb_protocols_define_transfer_receipt_pointer;
    cpb_protocols_status (*cpb_protocols_open_transfer_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint32_t, uint16_t, cpb_transfer_name *) =
        cpb_protocols_open_transfer;
    (void)cpb_protocols_open_transfer_pointer;
    cpb_protocols_status (*cpb_protocols_get_notification_transfer_pointer)(
        const cpb_protocols *, const cpb_exchange_id *, cpb_transfer_name *) =
        cpb_protocols_get_notification_transfer;
    (void)cpb_protocols_get_notification_transfer_pointer;
    cpb_protocols_status (*cpb_protocols_request_receipt_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const cpb_transfer_name *, cpb_exchange_id *) =
        cpb_protocols_request_receipt;
    (void)cpb_protocols_request_receipt_pointer;
    cpb_protocols_status (*cpb_protocols_discard_transfer_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint32_t) =
        cpb_protocols_discard_transfer;
    (void)cpb_protocols_discard_transfer_pointer;
    size_t (*cpb_object_hasher_size_pointer)(void) = cpb_object_hasher_size;
    (void)cpb_object_hasher_size_pointer;
    cpb_protocols_status (*cpb_object_hasher_init_pointer)(
        cpb_object_hasher **, void *, size_t, cpb_cipher_suite) =
        cpb_object_hasher_init;
    (void)cpb_object_hasher_init_pointer;
    cpb_protocols_status (*cpb_object_hasher_update_pointer)(
        cpb_object_hasher *, const uint8_t *, size_t) =
        cpb_object_hasher_update;
    (void)cpb_object_hasher_update_pointer;
    cpb_protocols_status (*cpb_object_hasher_finish_pointer)(
        cpb_object_hasher *, cpb_object_hash *) =
        cpb_object_hasher_finish;
    (void)cpb_object_hasher_finish_pointer;
    cpb_protocols_status (*cpb_protocols_define_object_transfer_pointer)(
        cpb_protocols *, cpb_core *, bool, uint32_t) =
        cpb_protocols_define_object_transfer;
    (void)cpb_protocols_define_object_transfer_pointer;
    cpb_protocols_status (*cpb_protocols_send_object_offer_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const cpb_object_offer *, cpb_exchange_id *) =
        cpb_protocols_send_object_offer;
    (void)cpb_protocols_send_object_offer_pointer;
    cpb_protocols_status (*cpb_read_object_offer_answer_pointer)(
        const uint8_t *, size_t, cpb_object_offer_answer *) =
        cpb_read_object_offer_answer;
    (void)cpb_read_object_offer_answer_pointer;
    cpb_protocols_status (*cpb_protocols_read_object_request_pointer)(
        const cpb_protocols *, uint64_t, cpb_object_request *) =
        cpb_protocols_read_object_request;
    (void)cpb_protocols_read_object_request_pointer;
    cpb_protocols_status (*cpb_protocols_answer_object_offer_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, uint64_t, cpb_object_offer_answer) =
        cpb_protocols_answer_object_offer;
    (void)cpb_protocols_answer_object_offer_pointer;
    cpb_protocols_status (*cpb_protocols_send_object_range_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, uint64_t, uint64_t, const uint8_t *, size_t, size_t *, bool *) =
        cpb_protocols_send_object_range;
    (void)cpb_protocols_send_object_range_pointer;
    cpb_protocols_status (*cpb_protocols_take_object_result_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, uint64_t, cpb_object_hash *, cpb_object_result *) =
        cpb_protocols_take_object_result;
    (void)cpb_protocols_take_object_result_pointer;
    cpb_protocols_status (*cpb_protocols_send_object_result_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const cpb_object_hash *, cpb_object_result, cpb_exchange_id *) =
        cpb_protocols_send_object_result;
    (void)cpb_protocols_send_object_result_pointer;
    uint32_t (*cpb_object_range_length_pointer)(uint32_t) = cpb_object_range_length;
    (void)cpb_object_range_length_pointer;
    size_t (*cpb_object_reading_size_pointer)(void) = cpb_object_reading_size;
    (void)cpb_object_reading_size_pointer;
    cpb_protocols_status (*cpb_object_reading_init_pointer)(
        cpb_object_reading **, void *, size_t, cpb_protocols *, cpb_core *, const cpb_object_hash *, uint64_t, const uint64_t *) =
        cpb_object_reading_init;
    (void)cpb_object_reading_init_pointer;
    cpb_protocols_status (*cpb_object_reading_init_application_data_pointer)(
        cpb_object_reading **, void *, size_t, cpb_protocols *, cpb_core *) =
        cpb_object_reading_init_application_data;
    (void)cpb_object_reading_init_application_data_pointer;
    cpb_protocols_status (*cpb_object_reading_get_state_pointer)(
        const cpb_object_reading *, cpb_object_reading_state *) =
        cpb_object_reading_get_state;
    (void)cpb_object_reading_get_state_pointer;
    cpb_protocols_status (*cpb_object_reading_take_stored_pointer)(
        cpb_object_reading *, const uint8_t *, size_t, cpb_object_reading_step *) =
        cpb_object_reading_take_stored;
    (void)cpb_object_reading_take_stored_pointer;
    cpb_protocols_status (*cpb_object_reading_ask_pointer)(
        cpb_object_reading *, cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, uint32_t, cpb_exchange_id *) =
        cpb_object_reading_ask;
    (void)cpb_object_reading_ask_pointer;
    cpb_protocols_status (*cpb_object_reading_take_pointer)(
        cpb_object_reading *, const cpb_protocols_event *, cpb_object_reading_step *) =
        cpb_object_reading_take;
    (void)cpb_object_reading_take_pointer;
    cpb_protocols_status (*cpb_object_reading_wipe_pointer)(
        cpb_object_reading *) =
        cpb_object_reading_wipe;
    (void)cpb_object_reading_wipe_pointer;
    cpb_protocols_status (*cpb_read_application_data_pointer)(
        const uint8_t *, size_t, cpb_application_data *) =
        cpb_read_application_data;
    (void)cpb_read_application_data_pointer;
    cpb_protocols_status (*cpb_get_application_data_entry_pointer)(
        const cpb_application_data *, uint32_t, cpb_application_data_entry *) =
        cpb_get_application_data_entry;
    (void)cpb_get_application_data_entry_pointer;
    cpb_protocols_status (*cpb_find_application_data_entry_pointer)(
        const cpb_application_data *, const char *, cpb_application_data_entry *) =
        cpb_find_application_data_entry;
    (void)cpb_find_application_data_entry_pointer;
    cpb_protocols_status (*cpb_change_application_data_pointer)(
        const uint8_t *, size_t, const char *, const cpb_bytes *, const uint8_t *, uint8_t *, size_t, size_t *) =
        cpb_change_application_data;
    (void)cpb_change_application_data_pointer;
    cpb_protocols_status (*cpb_protocols_get_application_data_state_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const uint8_t *, size_t, cpb_application_data_state *, cpb_application_data *) =
        cpb_protocols_get_application_data_state;
    (void)cpb_protocols_get_application_data_state_pointer;
    cpb_protocols_status (*cpb_protocols_define_membership_request_pointer)(
        cpb_protocols *, cpb_core *, uint32_t) =
        cpb_protocols_define_membership_request;
    (void)cpb_protocols_define_membership_request_pointer;
    cpb_protocols_status (*cpb_protocols_send_device_code_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const uint8_t *, size_t, cpb_exchange_id *) =
        cpb_protocols_send_device_code;
    (void)cpb_protocols_send_device_code_pointer;
    cpb_protocols_status (*cpb_protocols_send_short_code_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const char *, size_t, cpb_exchange_id *) =
        cpb_protocols_send_short_code;
    (void)cpb_protocols_send_short_code_pointer;
    cpb_protocols_status (*cpb_protocols_request_code_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, cpb_exchange_id *) =
        cpb_protocols_request_code;
    (void)cpb_protocols_request_code_pointer;
    cpb_protocols_status (*cpb_protocols_request_code_state_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, const cpb_exchange_id *, cpb_exchange_id *) =
        cpb_protocols_request_code_state;
    (void)cpb_protocols_request_code_state_pointer;
    cpb_protocols_status (*cpb_read_code_state_pointer)(
        const uint8_t *, size_t, cpb_code_state *) =
        cpb_read_code_state;
    (void)cpb_read_code_state_pointer;
    cpb_protocols_status (*cpb_protocols_send_leave_pointer)(
        cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, cpb_exchange_id *) =
        cpb_protocols_send_leave;
    (void)cpb_protocols_send_leave_pointer;
    size_t (*cpb_membership_host_size_pointer)(uint32_t) = cpb_membership_host_size;
    (void)cpb_membership_host_size_pointer;
    cpb_protocols_status (*cpb_membership_host_init_pointer)(
        cpb_membership_host **, void *, size_t, const cpb_membership_host_config *) =
        cpb_membership_host_init;
    (void)cpb_membership_host_init_pointer;
    cpb_protocols_status (*cpb_membership_host_load_record_pointer)(
        cpb_membership_host *, const cpb_key_reference *, const uint8_t *, size_t) =
        cpb_membership_host_load_record;
    (void)cpb_membership_host_load_record_pointer;
    cpb_protocols_status (*cpb_membership_host_allow_pointer)(
        cpb_membership_host *, const cpb_key_reference *, bool, bool) =
        cpb_membership_host_allow;
    (void)cpb_membership_host_allow_pointer;
    cpb_protocols_status (*cpb_membership_host_handle_event_pointer)(
        cpb_membership_host *, cpb_protocols *, cpb_core *, uint64_t, const cpb_event *, bool *) =
        cpb_membership_host_handle_event;
    (void)cpb_membership_host_handle_event_pointer;
    cpb_protocols_status (*cpb_membership_host_take_request_pointer)(
        cpb_membership_host *, cpb_protocols *, cpb_core *, uint64_t, uint64_t) =
        cpb_membership_host_take_request;
    (void)cpb_membership_host_take_request_pointer;
    cpb_protocols_status (*cpb_membership_host_poll_record_pointer)(
        cpb_membership_host *, cpb_key_reference *, uint8_t *, size_t, size_t *) =
        cpb_membership_host_poll_record;
    (void)cpb_membership_host_poll_record_pointer;
    cpb_protocols_status (*cpb_membership_host_record_stored_pointer)(
        cpb_membership_host *, cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *, bool) =
        cpb_membership_host_record_stored;
    (void)cpb_membership_host_record_stored_pointer;
    cpb_protocols_status (*cpb_membership_host_get_origin_pointer)(
        const cpb_membership_host *, const uint8_t *, size_t, cpb_code_origin *) =
        cpb_membership_host_get_origin;
    (void)cpb_membership_host_get_origin_pointer;
    cpb_protocols_status (*cpb_membership_host_poll_notice_pointer)(
        cpb_membership_host *, cpb_membership_notice *) =
        cpb_membership_host_poll_notice;
    (void)cpb_membership_host_poll_notice_pointer;
    cpb_protocols_status (*cpb_membership_host_keep_member_pointer)(
        cpb_membership_host *, cpb_protocols *, cpb_core *, uint64_t, const cpb_key_reference *) =
        cpb_membership_host_keep_member;
    (void)cpb_membership_host_keep_member_pointer;
    cpb_protocols_status (*cpb_membership_host_wipe_pointer)(
        cpb_membership_host *) =
        cpb_membership_host_wipe;
    (void)cpb_membership_host_wipe_pointer;
    return 0;
}
