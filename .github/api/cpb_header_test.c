/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/*
 * Compilation test of include/cpb.h, built from docs/spec/api.toml by .github/scripts/check_api.py;
 * do not edit by hand. CI compiles it with every C compiler it has
 * (.github/scripts/compile_header.sh). The values it expects of the constants are those of
 * docs/spec/format-schema.json.
 */

#include "cpb.h"
#include "cpb.h" /* the include guard holds */

_Static_assert(CPB_SALT_LENGTH == 32u, "CPB_SALT_LENGTH of the format");
_Static_assert(CPB_CODE_SECRET_LENGTH == 32u, "CPB_CODE_SECRET_LENGTH of the format");
_Static_assert(CPB_KEY_POINTER_LENGTH == 8u, "CPB_KEY_POINTER_LENGTH of the format");
_Static_assert(CPB_MAX_MEMBERS == 65535u, "CPB_MAX_MEMBERS of the format");
_Static_assert(CPB_MAX_EPOCH == 65535u, "CPB_MAX_EPOCH of the format");
_Static_assert(CPB_FIRST_GROUP_STATE_NUMBER == 1u, "CPB_FIRST_GROUP_STATE_NUMBER of the format");
_Static_assert(CPB_CLOSURE_STATE_NUMBER == 4294967295u, "CPB_CLOSURE_STATE_NUMBER of the format");
_Static_assert(CPB_MAX_LINE_LIST_ENTRIES == 4096u, "CPB_MAX_LINE_LIST_ENTRIES of the format");
_Static_assert(CPB_MAX_PATH_HASHES == 16u, "CPB_MAX_PATH_HASHES of the format");
_Static_assert(CPB_MAX_DISPLAY_NAME_LENGTH == 255u, "CPB_MAX_DISPLAY_NAME_LENGTH of the format");
_Static_assert(CPB_MAX_PAYLOAD_LENGTH == 1024u, "CPB_MAX_PAYLOAD_LENGTH of the format");
_Static_assert(CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES == 255u, "CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES of the format");
_Static_assert(CPB_MAX_LINE_RUNS == 2047u, "CPB_MAX_LINE_RUNS of the format");
_Static_assert(CPB_MIN_SESSION_LIFETIME == 1u, "CPB_MIN_SESSION_LIFETIME of the format");
_Static_assert(CPB_MIN_PBKDF_ITERATIONS == 1000u, "CPB_MIN_PBKDF_ITERATIONS of the format");
_Static_assert(CPB_MAX_PBKDF_ITERATIONS == 100000u, "CPB_MAX_PBKDF_ITERATIONS of the format");
_Static_assert(CPB_MAX_SHORT_CODE_FAILURES == 20u, "CPB_MAX_SHORT_CODE_FAILURES of the format");
_Static_assert(CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW == 5u, "CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW of the format");
_Static_assert(CPB_MAX_SHORT_CODE_WINDOW_SECONDS == 900u, "CPB_MAX_SHORT_CODE_WINDOW_SECONDS of the format");
_Static_assert(CPB_MAX_HASH_LENGTH >= 48u, "CPB_MAX_HASH_LENGTH holds every cipher suite");

_Static_assert(sizeof(cpb_status) == sizeof(uint32_t), "cpb_status is 32 bits");
_Static_assert(sizeof(cpb_diagnostics_mode) == sizeof(uint32_t), "cpb_diagnostics_mode is 32 bits");
_Static_assert(sizeof(cpb_error_class) == sizeof(uint32_t), "cpb_error_class is 32 bits");
_Static_assert(sizeof(cpb_build_feature) == sizeof(uint32_t), "cpb_build_feature is 32 bits");
_Static_assert(sizeof(cpb_log_level) == sizeof(uint32_t), "cpb_log_level is 32 bits");
_Static_assert(sizeof(cpb_check) == sizeof(uint32_t), "cpb_check is 32 bits");
_Static_assert(sizeof(cpb_cipher_suite) == sizeof(uint32_t), "cpb_cipher_suite is 32 bits");
_Static_assert(sizeof(cpb_message_kind) == sizeof(uint32_t), "cpb_message_kind is 32 bits");
_Static_assert(sizeof(cpb_packet_kind) == sizeof(uint32_t), "cpb_packet_kind is 32 bits");
_Static_assert(sizeof(cpb_destination_kind) == sizeof(uint32_t), "cpb_destination_kind is 32 bits");
_Static_assert(sizeof(cpb_role) == sizeof(uint32_t), "cpb_role is 32 bits");
_Static_assert(sizeof(cpb_group_state_source) == sizeof(uint32_t), "cpb_group_state_source is 32 bits");
_Static_assert(sizeof(cpb_stop_reason) == sizeof(uint32_t), "cpb_stop_reason is 32 bits");
_Static_assert(sizeof(cpb_key_location) == sizeof(uint32_t), "cpb_key_location is 32 bits");
_Static_assert(sizeof(cpb_signing_key) == sizeof(uint32_t), "cpb_signing_key is 32 bits");
_Static_assert(sizeof(cpb_code_close_reason) == sizeof(uint32_t), "cpb_code_close_reason is 32 bits");
_Static_assert(sizeof(cpb_short_code_close_reason) == sizeof(uint32_t), "cpb_short_code_close_reason is 32 bits");
_Static_assert(sizeof(cpb_transfer_direction) == sizeof(uint32_t), "cpb_transfer_direction is 32 bits");
_Static_assert(sizeof(cpb_transfer_end_reason) == sizeof(uint32_t), "cpb_transfer_end_reason is 32 bits");
_Static_assert(sizeof(cpb_record_kind) == sizeof(uint32_t), "cpb_record_kind is 32 bits");
_Static_assert(sizeof(cpb_store_operation) == sizeof(uint32_t), "cpb_store_operation is 32 bits");
_Static_assert(sizeof(cpb_event_kind) == sizeof(uint32_t), "cpb_event_kind is 32 bits");

/* Every function is declared with the parameters of api.toml. */
int cpb_header_test(void);
int cpb_header_test(void)
{
    uint32_t (*cpb_api_version_pointer)(void) = cpb_api_version;
    (void)cpb_api_version_pointer;
    uint32_t (*cpb_build_features_pointer)(void) = cpb_build_features;
    (void)cpb_build_features_pointer;
    cpb_status (*cpb_get_suite_lengths_pointer)(
        cpb_cipher_suite, cpb_suite_lengths *) =
        cpb_get_suite_lengths;
    (void)cpb_get_suite_lengths_pointer;
    cpb_error_class (*cpb_status_class_pointer)(cpb_status) = cpb_status_class;
    (void)cpb_status_class_pointer;
    const char *(*cpb_status_text_pointer)(cpb_status) = cpb_status_text;
    (void)cpb_status_text_pointer;
    cpb_status (*cpb_describe_log_record_pointer)(
        const cpb_log_record *, char *, size_t, size_t *) =
        cpb_describe_log_record;
    (void)cpb_describe_log_record_pointer;
    cpb_status (*cpb_make_owner_key_pair_pointer)(
        cpb_cipher_suite, const uint8_t *, size_t, uint8_t *, size_t, size_t *, uint8_t *, size_t, size_t *) =
        cpb_make_owner_key_pair;
    (void)cpb_make_owner_key_pair_pointer;
    cpb_status (*cpb_make_owner_key_pair_from_seed_pointer)(
        cpb_cipher_suite, const uint8_t *, size_t, uint8_t *, size_t, size_t *, uint8_t *, size_t, size_t *) =
        cpb_make_owner_key_pair_from_seed;
    (void)cpb_make_owner_key_pair_from_seed_pointer;
    cpb_status (*cpb_sign_with_owner_key_pointer)(
        cpb_cipher_suite, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t, size_t *) =
        cpb_sign_with_owner_key;
    (void)cpb_sign_with_owner_key_pointer;
    cpb_status (*cpb_core_memory_size_pointer)(
        const cpb_core_config *, size_t *) =
        cpb_core_memory_size;
    (void)cpb_core_memory_size_pointer;
    cpb_status (*cpb_core_init_pointer)(
        cpb_core **, void *, size_t, const cpb_core_config *) =
        cpb_core_init;
    (void)cpb_core_init_pointer;
    cpb_status (*cpb_core_wipe_pointer)(cpb_core *) = cpb_core_wipe;
    (void)cpb_core_wipe_pointer;
    cpb_status (*cpb_core_set_diagnostics_mode_pointer)(
        cpb_core *, cpb_diagnostics_mode) =
        cpb_core_set_diagnostics_mode;
    (void)cpb_core_set_diagnostics_mode_pointer;
    cpb_status (*cpb_core_add_entropy_pointer)(
        cpb_core *, const uint8_t *, size_t) =
        cpb_core_add_entropy;
    (void)cpb_core_add_entropy_pointer;
    cpb_status (*cpb_core_load_record_pointer)(
        cpb_core *, cpb_record_kind, uint32_t, uint64_t, uint64_t, const uint8_t *, size_t) =
        cpb_core_load_record;
    (void)cpb_core_load_record_pointer;
    cpb_status (*cpb_core_generate_device_key_pointer)(
        cpb_core *, cpb_cipher_suite) =
        cpb_core_generate_device_key;
    (void)cpb_core_generate_device_key_pointer;
    cpb_status (*cpb_core_set_external_device_key_pointer)(
        cpb_core *, cpb_cipher_suite, const uint8_t *, size_t) =
        cpb_core_set_external_device_key;
    (void)cpb_core_set_external_device_key_pointer;
    cpb_status (*cpb_core_get_device_key_pointer)(
        const cpb_core *, uint8_t *, size_t, size_t *) =
        cpb_core_get_device_key;
    (void)cpb_core_get_device_key_pointer;
    cpb_status (*cpb_core_start_session_pointer)(cpb_core *, uint64_t) = cpb_core_start_session;
    (void)cpb_core_start_session_pointer;
    cpb_status (*cpb_core_set_session_lifetime_pointer)(
        cpb_core *, uint32_t) =
        cpb_core_set_session_lifetime;
    (void)cpb_core_set_session_lifetime_pointer;
    cpb_status (*cpb_core_receive_pointer)(
        cpb_core *, uint64_t, const cpb_transport_address *, uint64_t, uint64_t, const uint8_t *, size_t) =
        cpb_core_receive;
    (void)cpb_core_receive_pointer;
    cpb_status (*cpb_core_handle_timeout_pointer)(cpb_core *, uint64_t) = cpb_core_handle_timeout;
    (void)cpb_core_handle_timeout_pointer;
    cpb_status (*cpb_core_poll_deadline_pointer)(
        const cpb_core *, uint64_t *) =
        cpb_core_poll_deadline;
    (void)cpb_core_poll_deadline_pointer;
    cpb_status (*cpb_core_poll_transmit_pointer)(
        cpb_core *, cpb_transmit *) =
        cpb_core_poll_transmit;
    (void)cpb_core_poll_transmit_pointer;
    cpb_status (*cpb_core_poll_store_pointer)(cpb_core *, cpb_store *) = cpb_core_poll_store;
    (void)cpb_core_poll_store_pointer;
    cpb_status (*cpb_core_confirm_store_pointer)(
        cpb_core *, uint32_t, cpb_status, int32_t) =
        cpb_core_confirm_store;
    (void)cpb_core_confirm_store_pointer;
    cpb_status (*cpb_core_poll_event_pointer)(cpb_core *, cpb_event *) = cpb_core_poll_event;
    (void)cpb_core_poll_event_pointer;
    cpb_status (*cpb_core_poll_log_pointer)(cpb_core *, cpb_log_record *) = cpb_core_poll_log;
    (void)cpb_core_poll_log_pointer;
    cpb_status (*cpb_core_last_error_pointer)(
        const cpb_core *, cpb_log_record *) =
        cpb_core_last_error;
    (void)cpb_core_last_error_pointer;
    cpb_status (*cpb_core_poll_signature_request_pointer)(
        cpb_core *, cpb_signature_request *) =
        cpb_core_poll_signature_request;
    (void)cpb_core_poll_signature_request_pointer;
    cpb_status (*cpb_core_supply_signature_pointer)(
        cpb_core *, uint32_t, const uint8_t *, size_t) =
        cpb_core_supply_signature;
    (void)cpb_core_supply_signature_pointer;
    cpb_status (*cpb_core_cancel_signature_request_pointer)(
        cpb_core *, uint32_t) =
        cpb_core_cancel_signature_request;
    (void)cpb_core_cancel_signature_request_pointer;
    cpb_status (*cpb_core_get_state_pointer)(
        const cpb_core *, cpb_core_state *) =
        cpb_core_get_state;
    (void)cpb_core_get_state_pointer;
    cpb_status (*cpb_core_get_peer_pointer)(
        const cpb_core *, uint32_t, cpb_peer_state *) =
        cpb_core_get_peer;
    (void)cpb_core_get_peer_pointer;
    cpb_status (*cpb_core_get_peer_address_pointer)(
        const cpb_core *, const cpb_key_reference *, uint32_t, cpb_transport_address *, uint64_t *) =
        cpb_core_get_peer_address;
    (void)cpb_core_get_peer_address_pointer;
    cpb_status (*cpb_core_open_transfer_pointer)(
        cpb_core *, uint64_t, const cpb_key_reference *, uint32_t, uint16_t, uint32_t *) =
        cpb_core_open_transfer;
    (void)cpb_core_open_transfer_pointer;
    cpb_status (*cpb_core_send_data_pointer)(
        cpb_core *, uint64_t, const cpb_key_reference *, uint32_t, uint32_t, bool, const uint8_t *, size_t) =
        cpb_core_send_data;
    (void)cpb_core_send_data_pointer;
    cpb_status (*cpb_core_cancel_transfer_pointer)(
        cpb_core *, uint64_t, const cpb_key_reference *, uint32_t) =
        cpb_core_cancel_transfer;
    (void)cpb_core_cancel_transfer_pointer;
    cpb_status (*cpb_core_set_receive_limit_pointer)(
        cpb_core *, uint16_t, uint32_t) =
        cpb_core_set_receive_limit;
    (void)cpb_core_set_receive_limit_pointer;
    cpb_status (*cpb_core_forget_transfers_pointer)(
        cpb_core *, const cpb_key_reference *, uint32_t) =
        cpb_core_forget_transfers;
    (void)cpb_core_forget_transfers_pointer;
    cpb_status (*cpb_core_forget_packets_pointer)(
        cpb_core *, const cpb_key_reference *, uint32_t, uint32_t) =
        cpb_core_forget_packets;
    (void)cpb_core_forget_packets_pointer;
    cpb_status (*cpb_core_suspend_member_pointer)(
        cpb_core *, uint64_t, const cpb_key_reference *) =
        cpb_core_suspend_member;
    (void)cpb_core_suspend_member_pointer;
    cpb_status (*cpb_core_cancel_suspension_pointer)(
        cpb_core *, uint64_t, const cpb_key_reference *) =
        cpb_core_cancel_suspension;
    (void)cpb_core_cancel_suspension_pointer;
    cpb_status (*cpb_core_certify_group_state_pointer)(
        cpb_core *, uint64_t) =
        cpb_core_certify_group_state;
    (void)cpb_core_certify_group_state_pointer;
    cpb_status (*cpb_core_issue_bootstrapping_code_pointer)(
        cpb_core *, uint64_t, uint32_t, const cpb_key_reference *, uint8_t *, size_t, size_t *, uint32_t *) =
        cpb_core_issue_bootstrapping_code;
    (void)cpb_core_issue_bootstrapping_code_pointer;
    cpb_status (*cpb_core_accept_bootstrapping_code_pointer)(
        cpb_core *, uint64_t, uint32_t, const uint8_t *, size_t, uint32_t *) =
        cpb_core_accept_bootstrapping_code;
    (void)cpb_core_accept_bootstrapping_code_pointer;
    cpb_status (*cpb_core_issue_device_bootstrapping_code_pointer)(
        cpb_core *, uint8_t *, size_t, size_t *) =
        cpb_core_issue_device_bootstrapping_code;
    (void)cpb_core_issue_device_bootstrapping_code_pointer;
    cpb_status (*cpb_core_start_bootstrapping_pointer)(
        cpb_core *, uint64_t, const uint8_t *, size_t, const uint8_t *, size_t) =
        cpb_core_start_bootstrapping;
    (void)cpb_core_start_bootstrapping_pointer;
    cpb_status (*cpb_core_issue_short_code_pointer)(
        cpb_core *, uint32_t, char *, size_t, size_t *) =
        cpb_core_issue_short_code;
    (void)cpb_core_issue_short_code_pointer;
    cpb_status (*cpb_core_open_short_code_window_pointer)(
        cpb_core *, uint64_t, uint32_t, const uint8_t *, size_t) =
        cpb_core_open_short_code_window;
    (void)cpb_core_open_short_code_window_pointer;
    cpb_status (*cpb_core_close_short_code_window_pointer)(
        cpb_core *, uint64_t) =
        cpb_core_close_short_code_window;
    (void)cpb_core_close_short_code_window_pointer;
    cpb_status (*cpb_core_enter_short_code_pointer)(
        cpb_core *, uint64_t, uint32_t, const char *, size_t, uint32_t *) =
        cpb_core_enter_short_code;
    (void)cpb_core_enter_short_code_pointer;
    cpb_status (*cpb_core_revoke_bootstrapping_code_pointer)(
        cpb_core *, uint64_t, uint32_t) =
        cpb_core_revoke_bootstrapping_code;
    (void)cpb_core_revoke_bootstrapping_code_pointer;
    cpb_status (*cpb_core_set_code_note_pointer)(
        cpb_core *, uint32_t, const uint8_t *, size_t) =
        cpb_core_set_code_note;
    (void)cpb_core_set_code_note_pointer;
    cpb_status (*cpb_core_create_group_pointer)(
        cpb_core *, cpb_cipher_suite, const uint8_t *, size_t, const uint8_t *, size_t) =
        cpb_core_create_group;
    (void)cpb_core_create_group_pointer;
    cpb_status (*cpb_core_take_group_copy_pointer)(
        cpb_core *, uint64_t, uint64_t, uint64_t, const uint8_t *, size_t, const uint8_t *, size_t) =
        cpb_core_take_group_copy;
    (void)cpb_core_take_group_copy_pointer;
    cpb_status (*cpb_core_get_admission_request_pointer)(
        const cpb_core *, uint32_t, cpb_admission_request *) =
        cpb_core_get_admission_request;
    (void)cpb_core_get_admission_request_pointer;
    cpb_status (*cpb_core_drop_admission_request_pointer)(
        cpb_core *, const uint8_t *, size_t) =
        cpb_core_drop_admission_request;
    (void)cpb_core_drop_admission_request_pointer;
    cpb_status (*cpb_core_draft_begin_pointer)(cpb_core *) = cpb_core_draft_begin;
    (void)cpb_core_draft_begin_pointer;
    cpb_status (*cpb_core_draft_add_member_pointer)(
        cpb_core *, const uint8_t *, size_t, const uint8_t *, size_t, uint16_t *) =
        cpb_core_draft_add_member;
    (void)cpb_core_draft_add_member_pointer;
    cpb_status (*cpb_core_draft_remove_member_pointer)(
        cpb_core *, const cpb_key_reference *) =
        cpb_core_draft_remove_member;
    (void)cpb_core_draft_remove_member_pointer;
    cpb_status (*cpb_core_get_group_state_pointer)(
        const cpb_core *, cpb_group_state_source, cpb_group_state *) =
        cpb_core_get_group_state;
    (void)cpb_core_get_group_state_pointer;
    cpb_status (*cpb_core_get_group_state_line_pointer)(
        const cpb_core *, cpb_group_state_source, uint16_t, cpb_group_state_line *) =
        cpb_core_get_group_state_line;
    (void)cpb_core_get_group_state_line_pointer;
    cpb_status (*cpb_core_get_permissions_pointer)(
        const cpb_core *, cpb_group_state_source, uint16_t, uint16_t, cpb_permission_run *) =
        cpb_core_get_permissions;
    (void)cpb_core_get_permissions_pointer;
    cpb_status (*cpb_core_draft_find_member_pointer)(
        const cpb_core *, const cpb_key_reference *, uint16_t *) =
        cpb_core_draft_find_member;
    (void)cpb_core_draft_find_member_pointer;
    cpb_status (*cpb_core_draft_set_permissions_pointer)(
        cpb_core *, uint16_t, uint16_t, uint16_t, bool) =
        cpb_core_draft_set_permissions;
    (void)cpb_core_draft_set_permissions_pointer;
    cpb_status (*cpb_core_draft_set_session_lifetime_pointer)(
        cpb_core *, uint32_t) =
        cpb_core_draft_set_session_lifetime;
    (void)cpb_core_draft_set_session_lifetime_pointer;
    cpb_status (*cpb_core_draft_set_group_name_pointer)(
        cpb_core *, const uint8_t *, size_t) =
        cpb_core_draft_set_group_name;
    (void)cpb_core_draft_set_group_name_pointer;
    cpb_status (*cpb_core_draft_set_application_data_hash_pointer)(
        cpb_core *, const uint8_t *, size_t) =
        cpb_core_draft_set_application_data_hash;
    (void)cpb_core_draft_set_application_data_hash_pointer;
    cpb_status (*cpb_core_approve_draft_pointer)(
        cpb_core *, uint64_t, const uint8_t *, size_t) =
        cpb_core_approve_draft;
    (void)cpb_core_approve_draft_pointer;
    cpb_status (*cpb_core_update_owner_key_pointer)(
        cpb_core *, uint64_t, const uint8_t *, size_t, const uint8_t *, size_t) =
        cpb_core_update_owner_key;
    (void)cpb_core_update_owner_key_pointer;
    cpb_status (*cpb_core_sign_group_closure_pointer)(
        cpb_core *, const uint8_t *, size_t) =
        cpb_core_sign_group_closure;
    (void)cpb_core_sign_group_closure_pointer;
    return 0;
}
