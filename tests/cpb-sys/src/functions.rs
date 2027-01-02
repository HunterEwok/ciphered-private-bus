// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

// Written by tools/make_ffi.py from docs/spec/api.toml; do not edit by hand.

#![allow(non_camel_case_types, missing_docs, unreachable_pub, clippy::all, clippy::pedantic)]

use crate::bindings::*;
use crate::libraries::{chosen, of_object};

/// The functions of the library that this crate links.
mod linked {
    use super::*;

    unsafe extern "C" {
        pub fn cpb_api_version() -> u32;
        pub fn cpb_build_features() -> u32;
        pub fn cpb_get_suite_lengths(cipher_suite: cpb_cipher_suite, lengths: *mut cpb_suite_lengths) -> cpb_status;
        pub fn cpb_status_class(status: cpb_status) -> cpb_error_class;
        pub fn cpb_status_text(status: cpb_status) -> *const core::ffi::c_char;
        pub fn cpb_describe_log_record(
            record: *const cpb_log_record,
            text: *mut core::ffi::c_char,
            capacity: usize,
            length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_make_owner_key_pair(
            cipher_suite: cpb_cipher_suite,
            random_bytes: *const u8,
            random_length: usize,
            private_key: *mut u8,
            private_key_capacity: usize,
            private_key_length: *mut usize,
            public_key: *mut u8,
            public_key_capacity: usize,
            public_key_length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_make_owner_key_pair_from_seed(
            cipher_suite: cpb_cipher_suite,
            seed: *const u8,
            seed_length: usize,
            private_key: *mut u8,
            private_key_capacity: usize,
            private_key_length: *mut usize,
            public_key: *mut u8,
            public_key_capacity: usize,
            public_key_length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_sign_with_owner_key(
            cipher_suite: cpb_cipher_suite,
            private_key: *const u8,
            private_key_length: usize,
            random_bytes: *const u8,
            random_length: usize,
            content: *const u8,
            content_length: usize,
            signature: *mut u8,
            signature_capacity: usize,
            signature_length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_core_memory_size(config: *const cpb_core_config, size: *mut usize) -> cpb_status;
        pub fn cpb_core_init(
            core: *mut *mut cpb_core,
            memory: *mut core::ffi::c_void,
            memory_size: usize,
            config: *const cpb_core_config,
        ) -> cpb_status;
        pub fn cpb_core_wipe(core: *mut cpb_core) -> cpb_status;
        pub fn cpb_core_set_diagnostics_mode(core: *mut cpb_core, mode: cpb_diagnostics_mode) -> cpb_status;
        pub fn cpb_core_add_entropy(core: *mut cpb_core, bytes: *const u8, length: usize) -> cpb_status;
        pub fn cpb_core_load_record(
            core: *mut cpb_core,
            record_kind: cpb_record_kind,
            record_index: u32,
            record_length: u64,
            offset: u64,
            bytes: *const u8,
            length: usize,
        ) -> cpb_status;
        pub fn cpb_core_generate_device_key(core: *mut cpb_core, cipher_suite: cpb_cipher_suite) -> cpb_status;
        pub fn cpb_core_set_external_device_key(
            core: *mut cpb_core,
            cipher_suite: cpb_cipher_suite,
            public_key: *const u8,
            length: usize,
        ) -> cpb_status;
        pub fn cpb_core_get_device_key(
            core: *const cpb_core,
            buffer: *mut u8,
            capacity: usize,
            length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_core_start_session(core: *mut cpb_core, now: u64) -> cpb_status;
        pub fn cpb_core_set_session_lifetime(core: *mut cpb_core, seconds: u32) -> cpb_status;
        pub fn cpb_core_receive(
            core: *mut cpb_core,
            now: u64,
            from: *const cpb_transport_address,
            message_length: u64,
            offset: u64,
            bytes: *const u8,
            length: usize,
        ) -> cpb_status;
        pub fn cpb_core_handle_timeout(core: *mut cpb_core, now: u64) -> cpb_status;
        pub fn cpb_core_poll_deadline(core: *const cpb_core, deadline: *mut u64) -> cpb_status;
        pub fn cpb_core_poll_transmit(core: *mut cpb_core, transmit: *mut cpb_transmit) -> cpb_status;
        pub fn cpb_core_poll_store(core: *mut cpb_core, store: *mut cpb_store) -> cpb_status;
        pub fn cpb_core_confirm_store(
            core: *mut cpb_core,
            store_id: u32,
            result: cpb_status,
            underlying_code: i32,
        ) -> cpb_status;
        pub fn cpb_core_poll_event(core: *mut cpb_core, event: *mut cpb_event) -> cpb_status;
        pub fn cpb_core_poll_log(core: *mut cpb_core, record: *mut cpb_log_record) -> cpb_status;
        pub fn cpb_core_last_error(core: *const cpb_core, record: *mut cpb_log_record) -> cpb_status;
        pub fn cpb_core_poll_signature_request(core: *mut cpb_core, request: *mut cpb_signature_request) -> cpb_status;
        pub fn cpb_core_supply_signature(
            core: *mut cpb_core,
            request_id: u32,
            signature: *const u8,
            length: usize,
        ) -> cpb_status;
        pub fn cpb_core_cancel_signature_request(core: *mut cpb_core, request_id: u32) -> cpb_status;
        pub fn cpb_core_get_state(core: *const cpb_core, state: *mut cpb_core_state) -> cpb_status;
        pub fn cpb_core_get_peer(core: *const cpb_core, position: u32, peer: *mut cpb_peer_state) -> cpb_status;
        pub fn cpb_core_get_peer_address(
            core: *const cpb_core,
            device: *const cpb_key_reference,
            position: u32,
            address: *mut cpb_transport_address,
            last_received: *mut u64,
        ) -> cpb_status;
        pub fn cpb_core_open_transfer(
            core: *mut cpb_core,
            now: u64,
            receiver: *const cpb_key_reference,
            max_transfer_length: u32,
            application_protocol: u16,
            transfer_number: *mut u32,
        ) -> cpb_status;
        pub fn cpb_core_send_data(
            core: *mut cpb_core,
            now: u64,
            receiver: *const cpb_key_reference,
            transfer_number: u32,
            packet_number: u32,
            end_of_transfer: bool,
            payload: *const u8,
            length: usize,
        ) -> cpb_status;
        pub fn cpb_core_cancel_transfer(
            core: *mut cpb_core,
            now: u64,
            receiver: *const cpb_key_reference,
            transfer_number: u32,
        ) -> cpb_status;
        pub fn cpb_core_set_receive_limit(
            core: *mut cpb_core,
            application_protocol: u16,
            max_packets: u32,
        ) -> cpb_status;
        pub fn cpb_core_forget_transfers(
            core: *mut cpb_core,
            sender: *const cpb_key_reference,
            threshold: u32,
        ) -> cpb_status;
        pub fn cpb_core_forget_packets(
            core: *mut cpb_core,
            sender: *const cpb_key_reference,
            transfer_number: u32,
            threshold: u32,
        ) -> cpb_status;
        pub fn cpb_core_suspend_member(core: *mut cpb_core, now: u64, member: *const cpb_key_reference) -> cpb_status;
        pub fn cpb_core_cancel_suspension(
            core: *mut cpb_core,
            now: u64,
            member: *const cpb_key_reference,
        ) -> cpb_status;
        pub fn cpb_core_certify_group_state(core: *mut cpb_core, now: u64) -> cpb_status;
        pub fn cpb_core_issue_bootstrapping_code(
            core: *mut cpb_core,
            now: u64,
            valid_seconds: u32,
            new_device: *const cpb_key_reference,
            code: *mut u8,
            capacity: usize,
            length: *mut usize,
            code_id: *mut u32,
        ) -> cpb_status;
        pub fn cpb_core_accept_bootstrapping_code(
            core: *mut cpb_core,
            now: u64,
            valid_seconds: u32,
            code: *const u8,
            length: usize,
            code_id: *mut u32,
        ) -> cpb_status;
        pub fn cpb_core_issue_device_bootstrapping_code(
            core: *mut cpb_core,
            code: *mut u8,
            capacity: usize,
            length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_core_start_bootstrapping(
            core: *mut cpb_core,
            now: u64,
            code: *const u8,
            code_length: usize,
            proposed_display_name: *const u8,
            name_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_issue_short_code(
            core: *mut cpb_core,
            pbkdf_iterations: u32,
            digits: *mut core::ffi::c_char,
            capacity: usize,
            length: *mut usize,
        ) -> cpb_status;
        pub fn cpb_core_open_short_code_window(
            core: *mut cpb_core,
            now: u64,
            window_seconds: u32,
            proposed_display_name: *const u8,
            name_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_close_short_code_window(core: *mut cpb_core, now: u64) -> cpb_status;
        pub fn cpb_core_enter_short_code(
            core: *mut cpb_core,
            now: u64,
            valid_seconds: u32,
            digits: *const core::ffi::c_char,
            length: usize,
            code_id: *mut u32,
        ) -> cpb_status;
        pub fn cpb_core_revoke_bootstrapping_code(core: *mut cpb_core, now: u64, code_id: u32) -> cpb_status;
        pub fn cpb_core_set_code_note(core: *mut cpb_core, code_id: u32, note: *const u8, length: usize) -> cpb_status;
        pub fn cpb_core_create_group(
            core: *mut cpb_core,
            cipher_suite: cpb_cipher_suite,
            confirming_key: *const u8,
            confirming_key_length: usize,
            recovery_key: *const u8,
            recovery_key_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_take_group_copy(
            core: *mut cpb_core,
            now: u64,
            copy_length: u64,
            offset: u64,
            bytes: *const u8,
            length: usize,
            recovery_key: *const u8,
            recovery_key_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_get_admission_request(
            core: *const cpb_core,
            position: u32,
            request: *mut cpb_admission_request,
        ) -> cpb_status;
        pub fn cpb_core_drop_admission_request(
            core: *mut cpb_core,
            code_number: *const u8,
            length: usize,
        ) -> cpb_status;
        pub fn cpb_core_draft_begin(core: *mut cpb_core) -> cpb_status;
        pub fn cpb_core_draft_add_member(
            core: *mut cpb_core,
            code_number: *const u8,
            code_number_length: usize,
            display_name: *const u8,
            name_length: usize,
            line_index: *mut u16,
        ) -> cpb_status;
        pub fn cpb_core_draft_remove_member(core: *mut cpb_core, device: *const cpb_key_reference) -> cpb_status;
        pub fn cpb_core_get_group_state(
            core: *const cpb_core,
            source: cpb_group_state_source,
            group_state: *mut cpb_group_state,
        ) -> cpb_status;
        pub fn cpb_core_get_group_state_line(
            core: *const cpb_core,
            source: cpb_group_state_source,
            line_index: u16,
            line: *mut cpb_group_state_line,
        ) -> cpb_status;
        pub fn cpb_core_get_permissions(
            core: *const cpb_core,
            source: cpb_group_state_source,
            sender_line: u16,
            first_receiver_line: u16,
            run: *mut cpb_permission_run,
        ) -> cpb_status;
        pub fn cpb_core_draft_find_member(
            core: *const cpb_core,
            device: *const cpb_key_reference,
            line_index: *mut u16,
        ) -> cpb_status;
        pub fn cpb_core_draft_set_permissions(
            core: *mut cpb_core,
            sender_line: u16,
            first_receiver_line: u16,
            receiver_count: u16,
            allowed: bool,
        ) -> cpb_status;
        pub fn cpb_core_draft_set_session_lifetime(core: *mut cpb_core, seconds: u32) -> cpb_status;
        pub fn cpb_core_draft_set_group_name(
            core: *mut cpb_core,
            display_name: *const u8,
            name_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_draft_set_application_data_hash(
            core: *mut cpb_core,
            hash: *const u8,
            hash_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_approve_draft(
            core: *mut cpb_core,
            now: u64,
            owner_key: *const u8,
            owner_key_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_update_owner_key(
            core: *mut cpb_core,
            now: u64,
            recovery_key: *const u8,
            recovery_key_length: usize,
            new_recovery_key: *const u8,
            new_recovery_key_length: usize,
        ) -> cpb_status;
        pub fn cpb_core_sign_group_closure(
            core: *mut cpb_core,
            recovery_key: *const u8,
            recovery_key_length: usize,
        ) -> cpb_status;
    }
}

/// The address of every function of a library.
#[derive(Clone, Copy, Debug)]
pub struct Functions {
    pub(crate) cpb_api_version: unsafe extern "C" fn() -> u32,
    pub(crate) cpb_build_features: unsafe extern "C" fn() -> u32,
    pub(crate) cpb_get_suite_lengths:
        unsafe extern "C" fn(cipher_suite: cpb_cipher_suite, lengths: *mut cpb_suite_lengths) -> cpb_status,
    pub(crate) cpb_status_class: unsafe extern "C" fn(status: cpb_status) -> cpb_error_class,
    pub(crate) cpb_status_text: unsafe extern "C" fn(status: cpb_status) -> *const core::ffi::c_char,
    pub(crate) cpb_describe_log_record: unsafe extern "C" fn(
        record: *const cpb_log_record,
        text: *mut core::ffi::c_char,
        capacity: usize,
        length: *mut usize,
    ) -> cpb_status,
    pub(crate) cpb_make_owner_key_pair: unsafe extern "C" fn(
        cipher_suite: cpb_cipher_suite,
        random_bytes: *const u8,
        random_length: usize,
        private_key: *mut u8,
        private_key_capacity: usize,
        private_key_length: *mut usize,
        public_key: *mut u8,
        public_key_capacity: usize,
        public_key_length: *mut usize,
    ) -> cpb_status,
    pub(crate) cpb_make_owner_key_pair_from_seed: unsafe extern "C" fn(
        cipher_suite: cpb_cipher_suite,
        seed: *const u8,
        seed_length: usize,
        private_key: *mut u8,
        private_key_capacity: usize,
        private_key_length: *mut usize,
        public_key: *mut u8,
        public_key_capacity: usize,
        public_key_length: *mut usize,
    ) -> cpb_status,
    pub(crate) cpb_sign_with_owner_key: unsafe extern "C" fn(
        cipher_suite: cpb_cipher_suite,
        private_key: *const u8,
        private_key_length: usize,
        random_bytes: *const u8,
        random_length: usize,
        content: *const u8,
        content_length: usize,
        signature: *mut u8,
        signature_capacity: usize,
        signature_length: *mut usize,
    ) -> cpb_status,
    pub(crate) cpb_core_memory_size:
        unsafe extern "C" fn(config: *const cpb_core_config, size: *mut usize) -> cpb_status,
    pub(crate) cpb_core_init: unsafe extern "C" fn(
        core: *mut *mut cpb_core,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        config: *const cpb_core_config,
    ) -> cpb_status,
    pub(crate) cpb_core_wipe: unsafe extern "C" fn(core: *mut cpb_core) -> cpb_status,
    pub(crate) cpb_core_set_diagnostics_mode:
        unsafe extern "C" fn(core: *mut cpb_core, mode: cpb_diagnostics_mode) -> cpb_status,
    pub(crate) cpb_core_add_entropy:
        unsafe extern "C" fn(core: *mut cpb_core, bytes: *const u8, length: usize) -> cpb_status,
    pub(crate) cpb_core_load_record: unsafe extern "C" fn(
        core: *mut cpb_core,
        record_kind: cpb_record_kind,
        record_index: u32,
        record_length: u64,
        offset: u64,
        bytes: *const u8,
        length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_generate_device_key:
        unsafe extern "C" fn(core: *mut cpb_core, cipher_suite: cpb_cipher_suite) -> cpb_status,
    pub(crate) cpb_core_set_external_device_key: unsafe extern "C" fn(
        core: *mut cpb_core,
        cipher_suite: cpb_cipher_suite,
        public_key: *const u8,
        length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_get_device_key:
        unsafe extern "C" fn(core: *const cpb_core, buffer: *mut u8, capacity: usize, length: *mut usize) -> cpb_status,
    pub(crate) cpb_core_start_session: unsafe extern "C" fn(core: *mut cpb_core, now: u64) -> cpb_status,
    pub(crate) cpb_core_set_session_lifetime: unsafe extern "C" fn(core: *mut cpb_core, seconds: u32) -> cpb_status,
    pub(crate) cpb_core_receive: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        from: *const cpb_transport_address,
        message_length: u64,
        offset: u64,
        bytes: *const u8,
        length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_handle_timeout: unsafe extern "C" fn(core: *mut cpb_core, now: u64) -> cpb_status,
    pub(crate) cpb_core_poll_deadline: unsafe extern "C" fn(core: *const cpb_core, deadline: *mut u64) -> cpb_status,
    pub(crate) cpb_core_poll_transmit:
        unsafe extern "C" fn(core: *mut cpb_core, transmit: *mut cpb_transmit) -> cpb_status,
    pub(crate) cpb_core_poll_store: unsafe extern "C" fn(core: *mut cpb_core, store: *mut cpb_store) -> cpb_status,
    pub(crate) cpb_core_confirm_store: unsafe extern "C" fn(
        core: *mut cpb_core,
        store_id: u32,
        result: cpb_status,
        underlying_code: i32,
    ) -> cpb_status,
    pub(crate) cpb_core_poll_event: unsafe extern "C" fn(core: *mut cpb_core, event: *mut cpb_event) -> cpb_status,
    pub(crate) cpb_core_poll_log: unsafe extern "C" fn(core: *mut cpb_core, record: *mut cpb_log_record) -> cpb_status,
    pub(crate) cpb_core_last_error:
        unsafe extern "C" fn(core: *const cpb_core, record: *mut cpb_log_record) -> cpb_status,
    pub(crate) cpb_core_poll_signature_request:
        unsafe extern "C" fn(core: *mut cpb_core, request: *mut cpb_signature_request) -> cpb_status,
    pub(crate) cpb_core_supply_signature:
        unsafe extern "C" fn(core: *mut cpb_core, request_id: u32, signature: *const u8, length: usize) -> cpb_status,
    pub(crate) cpb_core_cancel_signature_request:
        unsafe extern "C" fn(core: *mut cpb_core, request_id: u32) -> cpb_status,
    pub(crate) cpb_core_get_state:
        unsafe extern "C" fn(core: *const cpb_core, state: *mut cpb_core_state) -> cpb_status,
    pub(crate) cpb_core_get_peer:
        unsafe extern "C" fn(core: *const cpb_core, position: u32, peer: *mut cpb_peer_state) -> cpb_status,
    pub(crate) cpb_core_get_peer_address: unsafe extern "C" fn(
        core: *const cpb_core,
        device: *const cpb_key_reference,
        position: u32,
        address: *mut cpb_transport_address,
        last_received: *mut u64,
    ) -> cpb_status,
    pub(crate) cpb_core_open_transfer: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        max_transfer_length: u32,
        application_protocol: u16,
        transfer_number: *mut u32,
    ) -> cpb_status,
    pub(crate) cpb_core_send_data: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        transfer_number: u32,
        packet_number: u32,
        end_of_transfer: bool,
        payload: *const u8,
        length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_cancel_transfer: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        transfer_number: u32,
    ) -> cpb_status,
    pub(crate) cpb_core_set_receive_limit:
        unsafe extern "C" fn(core: *mut cpb_core, application_protocol: u16, max_packets: u32) -> cpb_status,
    pub(crate) cpb_core_forget_transfers:
        unsafe extern "C" fn(core: *mut cpb_core, sender: *const cpb_key_reference, threshold: u32) -> cpb_status,
    pub(crate) cpb_core_forget_packets: unsafe extern "C" fn(
        core: *mut cpb_core,
        sender: *const cpb_key_reference,
        transfer_number: u32,
        threshold: u32,
    ) -> cpb_status,
    pub(crate) cpb_core_suspend_member:
        unsafe extern "C" fn(core: *mut cpb_core, now: u64, member: *const cpb_key_reference) -> cpb_status,
    pub(crate) cpb_core_cancel_suspension:
        unsafe extern "C" fn(core: *mut cpb_core, now: u64, member: *const cpb_key_reference) -> cpb_status,
    pub(crate) cpb_core_certify_group_state: unsafe extern "C" fn(core: *mut cpb_core, now: u64) -> cpb_status,
    pub(crate) cpb_core_issue_bootstrapping_code: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        valid_seconds: u32,
        new_device: *const cpb_key_reference,
        code: *mut u8,
        capacity: usize,
        length: *mut usize,
        code_id: *mut u32,
    ) -> cpb_status,
    pub(crate) cpb_core_accept_bootstrapping_code: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        valid_seconds: u32,
        code: *const u8,
        length: usize,
        code_id: *mut u32,
    ) -> cpb_status,
    pub(crate) cpb_core_issue_device_bootstrapping_code:
        unsafe extern "C" fn(core: *mut cpb_core, code: *mut u8, capacity: usize, length: *mut usize) -> cpb_status,
    pub(crate) cpb_core_start_bootstrapping: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        code: *const u8,
        code_length: usize,
        proposed_display_name: *const u8,
        name_length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_issue_short_code: unsafe extern "C" fn(
        core: *mut cpb_core,
        pbkdf_iterations: u32,
        digits: *mut core::ffi::c_char,
        capacity: usize,
        length: *mut usize,
    ) -> cpb_status,
    pub(crate) cpb_core_open_short_code_window: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        window_seconds: u32,
        proposed_display_name: *const u8,
        name_length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_close_short_code_window: unsafe extern "C" fn(core: *mut cpb_core, now: u64) -> cpb_status,
    pub(crate) cpb_core_enter_short_code: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        valid_seconds: u32,
        digits: *const core::ffi::c_char,
        length: usize,
        code_id: *mut u32,
    ) -> cpb_status,
    pub(crate) cpb_core_revoke_bootstrapping_code:
        unsafe extern "C" fn(core: *mut cpb_core, now: u64, code_id: u32) -> cpb_status,
    pub(crate) cpb_core_set_code_note:
        unsafe extern "C" fn(core: *mut cpb_core, code_id: u32, note: *const u8, length: usize) -> cpb_status,
    pub(crate) cpb_core_create_group: unsafe extern "C" fn(
        core: *mut cpb_core,
        cipher_suite: cpb_cipher_suite,
        confirming_key: *const u8,
        confirming_key_length: usize,
        recovery_key: *const u8,
        recovery_key_length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_take_group_copy: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        copy_length: u64,
        offset: u64,
        bytes: *const u8,
        length: usize,
        recovery_key: *const u8,
        recovery_key_length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_get_admission_request:
        unsafe extern "C" fn(core: *const cpb_core, position: u32, request: *mut cpb_admission_request) -> cpb_status,
    pub(crate) cpb_core_drop_admission_request:
        unsafe extern "C" fn(core: *mut cpb_core, code_number: *const u8, length: usize) -> cpb_status,
    pub(crate) cpb_core_draft_begin: unsafe extern "C" fn(core: *mut cpb_core) -> cpb_status,
    pub(crate) cpb_core_draft_add_member: unsafe extern "C" fn(
        core: *mut cpb_core,
        code_number: *const u8,
        code_number_length: usize,
        display_name: *const u8,
        name_length: usize,
        line_index: *mut u16,
    ) -> cpb_status,
    pub(crate) cpb_core_draft_remove_member:
        unsafe extern "C" fn(core: *mut cpb_core, device: *const cpb_key_reference) -> cpb_status,
    pub(crate) cpb_core_get_group_state: unsafe extern "C" fn(
        core: *const cpb_core,
        source: cpb_group_state_source,
        group_state: *mut cpb_group_state,
    ) -> cpb_status,
    pub(crate) cpb_core_get_group_state_line: unsafe extern "C" fn(
        core: *const cpb_core,
        source: cpb_group_state_source,
        line_index: u16,
        line: *mut cpb_group_state_line,
    ) -> cpb_status,
    pub(crate) cpb_core_get_permissions: unsafe extern "C" fn(
        core: *const cpb_core,
        source: cpb_group_state_source,
        sender_line: u16,
        first_receiver_line: u16,
        run: *mut cpb_permission_run,
    ) -> cpb_status,
    pub(crate) cpb_core_draft_find_member: unsafe extern "C" fn(
        core: *const cpb_core,
        device: *const cpb_key_reference,
        line_index: *mut u16,
    ) -> cpb_status,
    pub(crate) cpb_core_draft_set_permissions: unsafe extern "C" fn(
        core: *mut cpb_core,
        sender_line: u16,
        first_receiver_line: u16,
        receiver_count: u16,
        allowed: bool,
    ) -> cpb_status,
    pub(crate) cpb_core_draft_set_session_lifetime:
        unsafe extern "C" fn(core: *mut cpb_core, seconds: u32) -> cpb_status,
    pub(crate) cpb_core_draft_set_group_name:
        unsafe extern "C" fn(core: *mut cpb_core, display_name: *const u8, name_length: usize) -> cpb_status,
    pub(crate) cpb_core_draft_set_application_data_hash:
        unsafe extern "C" fn(core: *mut cpb_core, hash: *const u8, hash_length: usize) -> cpb_status,
    pub(crate) cpb_core_approve_draft: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        owner_key: *const u8,
        owner_key_length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_update_owner_key: unsafe extern "C" fn(
        core: *mut cpb_core,
        now: u64,
        recovery_key: *const u8,
        recovery_key_length: usize,
        new_recovery_key: *const u8,
        new_recovery_key_length: usize,
    ) -> cpb_status,
    pub(crate) cpb_core_sign_group_closure:
        unsafe extern "C" fn(core: *mut cpb_core, recovery_key: *const u8, recovery_key_length: usize) -> cpb_status,
}

impl Functions {
    /// Those of the library that this crate links.
    pub(crate) const LINKED: Self = Self {
        cpb_api_version: linked::cpb_api_version,
        cpb_build_features: linked::cpb_build_features,
        cpb_get_suite_lengths: linked::cpb_get_suite_lengths,
        cpb_status_class: linked::cpb_status_class,
        cpb_status_text: linked::cpb_status_text,
        cpb_describe_log_record: linked::cpb_describe_log_record,
        cpb_make_owner_key_pair: linked::cpb_make_owner_key_pair,
        cpb_make_owner_key_pair_from_seed: linked::cpb_make_owner_key_pair_from_seed,
        cpb_sign_with_owner_key: linked::cpb_sign_with_owner_key,
        cpb_core_memory_size: linked::cpb_core_memory_size,
        cpb_core_init: linked::cpb_core_init,
        cpb_core_wipe: linked::cpb_core_wipe,
        cpb_core_set_diagnostics_mode: linked::cpb_core_set_diagnostics_mode,
        cpb_core_add_entropy: linked::cpb_core_add_entropy,
        cpb_core_load_record: linked::cpb_core_load_record,
        cpb_core_generate_device_key: linked::cpb_core_generate_device_key,
        cpb_core_set_external_device_key: linked::cpb_core_set_external_device_key,
        cpb_core_get_device_key: linked::cpb_core_get_device_key,
        cpb_core_start_session: linked::cpb_core_start_session,
        cpb_core_set_session_lifetime: linked::cpb_core_set_session_lifetime,
        cpb_core_receive: linked::cpb_core_receive,
        cpb_core_handle_timeout: linked::cpb_core_handle_timeout,
        cpb_core_poll_deadline: linked::cpb_core_poll_deadline,
        cpb_core_poll_transmit: linked::cpb_core_poll_transmit,
        cpb_core_poll_store: linked::cpb_core_poll_store,
        cpb_core_confirm_store: linked::cpb_core_confirm_store,
        cpb_core_poll_event: linked::cpb_core_poll_event,
        cpb_core_poll_log: linked::cpb_core_poll_log,
        cpb_core_last_error: linked::cpb_core_last_error,
        cpb_core_poll_signature_request: linked::cpb_core_poll_signature_request,
        cpb_core_supply_signature: linked::cpb_core_supply_signature,
        cpb_core_cancel_signature_request: linked::cpb_core_cancel_signature_request,
        cpb_core_get_state: linked::cpb_core_get_state,
        cpb_core_get_peer: linked::cpb_core_get_peer,
        cpb_core_get_peer_address: linked::cpb_core_get_peer_address,
        cpb_core_open_transfer: linked::cpb_core_open_transfer,
        cpb_core_send_data: linked::cpb_core_send_data,
        cpb_core_cancel_transfer: linked::cpb_core_cancel_transfer,
        cpb_core_set_receive_limit: linked::cpb_core_set_receive_limit,
        cpb_core_forget_transfers: linked::cpb_core_forget_transfers,
        cpb_core_forget_packets: linked::cpb_core_forget_packets,
        cpb_core_suspend_member: linked::cpb_core_suspend_member,
        cpb_core_cancel_suspension: linked::cpb_core_cancel_suspension,
        cpb_core_certify_group_state: linked::cpb_core_certify_group_state,
        cpb_core_issue_bootstrapping_code: linked::cpb_core_issue_bootstrapping_code,
        cpb_core_accept_bootstrapping_code: linked::cpb_core_accept_bootstrapping_code,
        cpb_core_issue_device_bootstrapping_code: linked::cpb_core_issue_device_bootstrapping_code,
        cpb_core_start_bootstrapping: linked::cpb_core_start_bootstrapping,
        cpb_core_issue_short_code: linked::cpb_core_issue_short_code,
        cpb_core_open_short_code_window: linked::cpb_core_open_short_code_window,
        cpb_core_close_short_code_window: linked::cpb_core_close_short_code_window,
        cpb_core_enter_short_code: linked::cpb_core_enter_short_code,
        cpb_core_revoke_bootstrapping_code: linked::cpb_core_revoke_bootstrapping_code,
        cpb_core_set_code_note: linked::cpb_core_set_code_note,
        cpb_core_create_group: linked::cpb_core_create_group,
        cpb_core_take_group_copy: linked::cpb_core_take_group_copy,
        cpb_core_get_admission_request: linked::cpb_core_get_admission_request,
        cpb_core_drop_admission_request: linked::cpb_core_drop_admission_request,
        cpb_core_draft_begin: linked::cpb_core_draft_begin,
        cpb_core_draft_add_member: linked::cpb_core_draft_add_member,
        cpb_core_draft_remove_member: linked::cpb_core_draft_remove_member,
        cpb_core_get_group_state: linked::cpb_core_get_group_state,
        cpb_core_get_group_state_line: linked::cpb_core_get_group_state_line,
        cpb_core_get_permissions: linked::cpb_core_get_permissions,
        cpb_core_draft_find_member: linked::cpb_core_draft_find_member,
        cpb_core_draft_set_permissions: linked::cpb_core_draft_set_permissions,
        cpb_core_draft_set_session_lifetime: linked::cpb_core_draft_set_session_lifetime,
        cpb_core_draft_set_group_name: linked::cpb_core_draft_set_group_name,
        cpb_core_draft_set_application_data_hash: linked::cpb_core_draft_set_application_data_hash,
        cpb_core_approve_draft: linked::cpb_core_approve_draft,
        cpb_core_update_owner_key: linked::cpb_core_update_owner_key,
        cpb_core_sign_group_closure: linked::cpb_core_sign_group_closure,
    };

    /// Those whose addresses `find` gives by their names; the name of the first that it does not give.
    ///
    /// # Safety
    ///
    /// Each address is that of the function of its name, declared as in the header.
    pub(crate) unsafe fn found(
        mut find: impl FnMut(&'static core::ffi::CStr) -> Option<core::ptr::NonNull<core::ffi::c_void>>,
    ) -> Result<Self, &'static core::ffi::CStr> {
        // SAFETY: as the caller promises, each address is that of a function of the type of its field.
        unsafe {
            Ok(Self {
                cpb_api_version: core::mem::transmute(find(c"cpb_api_version").ok_or(c"cpb_api_version")?.as_ptr()),
                cpb_build_features: core::mem::transmute(
                    find(c"cpb_build_features").ok_or(c"cpb_build_features")?.as_ptr(),
                ),
                cpb_get_suite_lengths: core::mem::transmute(
                    find(c"cpb_get_suite_lengths").ok_or(c"cpb_get_suite_lengths")?.as_ptr(),
                ),
                cpb_status_class: core::mem::transmute(find(c"cpb_status_class").ok_or(c"cpb_status_class")?.as_ptr()),
                cpb_status_text: core::mem::transmute(find(c"cpb_status_text").ok_or(c"cpb_status_text")?.as_ptr()),
                cpb_describe_log_record: core::mem::transmute(
                    find(c"cpb_describe_log_record").ok_or(c"cpb_describe_log_record")?.as_ptr(),
                ),
                cpb_make_owner_key_pair: core::mem::transmute(
                    find(c"cpb_make_owner_key_pair").ok_or(c"cpb_make_owner_key_pair")?.as_ptr(),
                ),
                cpb_make_owner_key_pair_from_seed: core::mem::transmute(
                    find(c"cpb_make_owner_key_pair_from_seed").ok_or(c"cpb_make_owner_key_pair_from_seed")?.as_ptr(),
                ),
                cpb_sign_with_owner_key: core::mem::transmute(
                    find(c"cpb_sign_with_owner_key").ok_or(c"cpb_sign_with_owner_key")?.as_ptr(),
                ),
                cpb_core_memory_size: core::mem::transmute(
                    find(c"cpb_core_memory_size").ok_or(c"cpb_core_memory_size")?.as_ptr(),
                ),
                cpb_core_init: core::mem::transmute(find(c"cpb_core_init").ok_or(c"cpb_core_init")?.as_ptr()),
                cpb_core_wipe: core::mem::transmute(find(c"cpb_core_wipe").ok_or(c"cpb_core_wipe")?.as_ptr()),
                cpb_core_set_diagnostics_mode: core::mem::transmute(
                    find(c"cpb_core_set_diagnostics_mode").ok_or(c"cpb_core_set_diagnostics_mode")?.as_ptr(),
                ),
                cpb_core_add_entropy: core::mem::transmute(
                    find(c"cpb_core_add_entropy").ok_or(c"cpb_core_add_entropy")?.as_ptr(),
                ),
                cpb_core_load_record: core::mem::transmute(
                    find(c"cpb_core_load_record").ok_or(c"cpb_core_load_record")?.as_ptr(),
                ),
                cpb_core_generate_device_key: core::mem::transmute(
                    find(c"cpb_core_generate_device_key").ok_or(c"cpb_core_generate_device_key")?.as_ptr(),
                ),
                cpb_core_set_external_device_key: core::mem::transmute(
                    find(c"cpb_core_set_external_device_key").ok_or(c"cpb_core_set_external_device_key")?.as_ptr(),
                ),
                cpb_core_get_device_key: core::mem::transmute(
                    find(c"cpb_core_get_device_key").ok_or(c"cpb_core_get_device_key")?.as_ptr(),
                ),
                cpb_core_start_session: core::mem::transmute(
                    find(c"cpb_core_start_session").ok_or(c"cpb_core_start_session")?.as_ptr(),
                ),
                cpb_core_set_session_lifetime: core::mem::transmute(
                    find(c"cpb_core_set_session_lifetime").ok_or(c"cpb_core_set_session_lifetime")?.as_ptr(),
                ),
                cpb_core_receive: core::mem::transmute(find(c"cpb_core_receive").ok_or(c"cpb_core_receive")?.as_ptr()),
                cpb_core_handle_timeout: core::mem::transmute(
                    find(c"cpb_core_handle_timeout").ok_or(c"cpb_core_handle_timeout")?.as_ptr(),
                ),
                cpb_core_poll_deadline: core::mem::transmute(
                    find(c"cpb_core_poll_deadline").ok_or(c"cpb_core_poll_deadline")?.as_ptr(),
                ),
                cpb_core_poll_transmit: core::mem::transmute(
                    find(c"cpb_core_poll_transmit").ok_or(c"cpb_core_poll_transmit")?.as_ptr(),
                ),
                cpb_core_poll_store: core::mem::transmute(
                    find(c"cpb_core_poll_store").ok_or(c"cpb_core_poll_store")?.as_ptr(),
                ),
                cpb_core_confirm_store: core::mem::transmute(
                    find(c"cpb_core_confirm_store").ok_or(c"cpb_core_confirm_store")?.as_ptr(),
                ),
                cpb_core_poll_event: core::mem::transmute(
                    find(c"cpb_core_poll_event").ok_or(c"cpb_core_poll_event")?.as_ptr(),
                ),
                cpb_core_poll_log: core::mem::transmute(
                    find(c"cpb_core_poll_log").ok_or(c"cpb_core_poll_log")?.as_ptr(),
                ),
                cpb_core_last_error: core::mem::transmute(
                    find(c"cpb_core_last_error").ok_or(c"cpb_core_last_error")?.as_ptr(),
                ),
                cpb_core_poll_signature_request: core::mem::transmute(
                    find(c"cpb_core_poll_signature_request").ok_or(c"cpb_core_poll_signature_request")?.as_ptr(),
                ),
                cpb_core_supply_signature: core::mem::transmute(
                    find(c"cpb_core_supply_signature").ok_or(c"cpb_core_supply_signature")?.as_ptr(),
                ),
                cpb_core_cancel_signature_request: core::mem::transmute(
                    find(c"cpb_core_cancel_signature_request").ok_or(c"cpb_core_cancel_signature_request")?.as_ptr(),
                ),
                cpb_core_get_state: core::mem::transmute(
                    find(c"cpb_core_get_state").ok_or(c"cpb_core_get_state")?.as_ptr(),
                ),
                cpb_core_get_peer: core::mem::transmute(
                    find(c"cpb_core_get_peer").ok_or(c"cpb_core_get_peer")?.as_ptr(),
                ),
                cpb_core_get_peer_address: core::mem::transmute(
                    find(c"cpb_core_get_peer_address").ok_or(c"cpb_core_get_peer_address")?.as_ptr(),
                ),
                cpb_core_open_transfer: core::mem::transmute(
                    find(c"cpb_core_open_transfer").ok_or(c"cpb_core_open_transfer")?.as_ptr(),
                ),
                cpb_core_send_data: core::mem::transmute(
                    find(c"cpb_core_send_data").ok_or(c"cpb_core_send_data")?.as_ptr(),
                ),
                cpb_core_cancel_transfer: core::mem::transmute(
                    find(c"cpb_core_cancel_transfer").ok_or(c"cpb_core_cancel_transfer")?.as_ptr(),
                ),
                cpb_core_set_receive_limit: core::mem::transmute(
                    find(c"cpb_core_set_receive_limit").ok_or(c"cpb_core_set_receive_limit")?.as_ptr(),
                ),
                cpb_core_forget_transfers: core::mem::transmute(
                    find(c"cpb_core_forget_transfers").ok_or(c"cpb_core_forget_transfers")?.as_ptr(),
                ),
                cpb_core_forget_packets: core::mem::transmute(
                    find(c"cpb_core_forget_packets").ok_or(c"cpb_core_forget_packets")?.as_ptr(),
                ),
                cpb_core_suspend_member: core::mem::transmute(
                    find(c"cpb_core_suspend_member").ok_or(c"cpb_core_suspend_member")?.as_ptr(),
                ),
                cpb_core_cancel_suspension: core::mem::transmute(
                    find(c"cpb_core_cancel_suspension").ok_or(c"cpb_core_cancel_suspension")?.as_ptr(),
                ),
                cpb_core_certify_group_state: core::mem::transmute(
                    find(c"cpb_core_certify_group_state").ok_or(c"cpb_core_certify_group_state")?.as_ptr(),
                ),
                cpb_core_issue_bootstrapping_code: core::mem::transmute(
                    find(c"cpb_core_issue_bootstrapping_code").ok_or(c"cpb_core_issue_bootstrapping_code")?.as_ptr(),
                ),
                cpb_core_accept_bootstrapping_code: core::mem::transmute(
                    find(c"cpb_core_accept_bootstrapping_code").ok_or(c"cpb_core_accept_bootstrapping_code")?.as_ptr(),
                ),
                cpb_core_issue_device_bootstrapping_code: core::mem::transmute(
                    find(c"cpb_core_issue_device_bootstrapping_code")
                        .ok_or(c"cpb_core_issue_device_bootstrapping_code")?
                        .as_ptr(),
                ),
                cpb_core_start_bootstrapping: core::mem::transmute(
                    find(c"cpb_core_start_bootstrapping").ok_or(c"cpb_core_start_bootstrapping")?.as_ptr(),
                ),
                cpb_core_issue_short_code: core::mem::transmute(
                    find(c"cpb_core_issue_short_code").ok_or(c"cpb_core_issue_short_code")?.as_ptr(),
                ),
                cpb_core_open_short_code_window: core::mem::transmute(
                    find(c"cpb_core_open_short_code_window").ok_or(c"cpb_core_open_short_code_window")?.as_ptr(),
                ),
                cpb_core_close_short_code_window: core::mem::transmute(
                    find(c"cpb_core_close_short_code_window").ok_or(c"cpb_core_close_short_code_window")?.as_ptr(),
                ),
                cpb_core_enter_short_code: core::mem::transmute(
                    find(c"cpb_core_enter_short_code").ok_or(c"cpb_core_enter_short_code")?.as_ptr(),
                ),
                cpb_core_revoke_bootstrapping_code: core::mem::transmute(
                    find(c"cpb_core_revoke_bootstrapping_code").ok_or(c"cpb_core_revoke_bootstrapping_code")?.as_ptr(),
                ),
                cpb_core_set_code_note: core::mem::transmute(
                    find(c"cpb_core_set_code_note").ok_or(c"cpb_core_set_code_note")?.as_ptr(),
                ),
                cpb_core_create_group: core::mem::transmute(
                    find(c"cpb_core_create_group").ok_or(c"cpb_core_create_group")?.as_ptr(),
                ),
                cpb_core_take_group_copy: core::mem::transmute(
                    find(c"cpb_core_take_group_copy").ok_or(c"cpb_core_take_group_copy")?.as_ptr(),
                ),
                cpb_core_get_admission_request: core::mem::transmute(
                    find(c"cpb_core_get_admission_request").ok_or(c"cpb_core_get_admission_request")?.as_ptr(),
                ),
                cpb_core_drop_admission_request: core::mem::transmute(
                    find(c"cpb_core_drop_admission_request").ok_or(c"cpb_core_drop_admission_request")?.as_ptr(),
                ),
                cpb_core_draft_begin: core::mem::transmute(
                    find(c"cpb_core_draft_begin").ok_or(c"cpb_core_draft_begin")?.as_ptr(),
                ),
                cpb_core_draft_add_member: core::mem::transmute(
                    find(c"cpb_core_draft_add_member").ok_or(c"cpb_core_draft_add_member")?.as_ptr(),
                ),
                cpb_core_draft_remove_member: core::mem::transmute(
                    find(c"cpb_core_draft_remove_member").ok_or(c"cpb_core_draft_remove_member")?.as_ptr(),
                ),
                cpb_core_get_group_state: core::mem::transmute(
                    find(c"cpb_core_get_group_state").ok_or(c"cpb_core_get_group_state")?.as_ptr(),
                ),
                cpb_core_get_group_state_line: core::mem::transmute(
                    find(c"cpb_core_get_group_state_line").ok_or(c"cpb_core_get_group_state_line")?.as_ptr(),
                ),
                cpb_core_get_permissions: core::mem::transmute(
                    find(c"cpb_core_get_permissions").ok_or(c"cpb_core_get_permissions")?.as_ptr(),
                ),
                cpb_core_draft_find_member: core::mem::transmute(
                    find(c"cpb_core_draft_find_member").ok_or(c"cpb_core_draft_find_member")?.as_ptr(),
                ),
                cpb_core_draft_set_permissions: core::mem::transmute(
                    find(c"cpb_core_draft_set_permissions").ok_or(c"cpb_core_draft_set_permissions")?.as_ptr(),
                ),
                cpb_core_draft_set_session_lifetime: core::mem::transmute(
                    find(c"cpb_core_draft_set_session_lifetime")
                        .ok_or(c"cpb_core_draft_set_session_lifetime")?
                        .as_ptr(),
                ),
                cpb_core_draft_set_group_name: core::mem::transmute(
                    find(c"cpb_core_draft_set_group_name").ok_or(c"cpb_core_draft_set_group_name")?.as_ptr(),
                ),
                cpb_core_draft_set_application_data_hash: core::mem::transmute(
                    find(c"cpb_core_draft_set_application_data_hash")
                        .ok_or(c"cpb_core_draft_set_application_data_hash")?
                        .as_ptr(),
                ),
                cpb_core_approve_draft: core::mem::transmute(
                    find(c"cpb_core_approve_draft").ok_or(c"cpb_core_approve_draft")?.as_ptr(),
                ),
                cpb_core_update_owner_key: core::mem::transmute(
                    find(c"cpb_core_update_owner_key").ok_or(c"cpb_core_update_owner_key")?.as_ptr(),
                ),
                cpb_core_sign_group_closure: core::mem::transmute(
                    find(c"cpb_core_sign_group_closure").ok_or(c"cpb_core_sign_group_closure")?.as_ptr(),
                ),
            })
        }
    }
}

pub unsafe extern "C" fn cpb_api_version() -> u32 {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_api_version)() }
}

pub unsafe extern "C" fn cpb_build_features() -> u32 {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_build_features)() }
}

pub unsafe extern "C" fn cpb_get_suite_lengths(
    cipher_suite: cpb_cipher_suite,
    lengths: *mut cpb_suite_lengths,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_get_suite_lengths)(cipher_suite, lengths) }
}

pub unsafe extern "C" fn cpb_status_class(status: cpb_status) -> cpb_error_class {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_status_class)(status) }
}

pub unsafe extern "C" fn cpb_status_text(status: cpb_status) -> *const core::ffi::c_char {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_status_text)(status) }
}

pub unsafe extern "C" fn cpb_describe_log_record(
    record: *const cpb_log_record,
    text: *mut core::ffi::c_char,
    capacity: usize,
    length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_describe_log_record)(record, text, capacity, length) }
}

pub unsafe extern "C" fn cpb_make_owner_key_pair(
    cipher_suite: cpb_cipher_suite,
    random_bytes: *const u8,
    random_length: usize,
    private_key: *mut u8,
    private_key_capacity: usize,
    private_key_length: *mut usize,
    public_key: *mut u8,
    public_key_capacity: usize,
    public_key_length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (chosen().cpb_make_owner_key_pair)(
            cipher_suite,
            random_bytes,
            random_length,
            private_key,
            private_key_capacity,
            private_key_length,
            public_key,
            public_key_capacity,
            public_key_length,
        )
    }
}

pub unsafe extern "C" fn cpb_make_owner_key_pair_from_seed(
    cipher_suite: cpb_cipher_suite,
    seed: *const u8,
    seed_length: usize,
    private_key: *mut u8,
    private_key_capacity: usize,
    private_key_length: *mut usize,
    public_key: *mut u8,
    public_key_capacity: usize,
    public_key_length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (chosen().cpb_make_owner_key_pair_from_seed)(
            cipher_suite,
            seed,
            seed_length,
            private_key,
            private_key_capacity,
            private_key_length,
            public_key,
            public_key_capacity,
            public_key_length,
        )
    }
}

pub unsafe extern "C" fn cpb_sign_with_owner_key(
    cipher_suite: cpb_cipher_suite,
    private_key: *const u8,
    private_key_length: usize,
    random_bytes: *const u8,
    random_length: usize,
    content: *const u8,
    content_length: usize,
    signature: *mut u8,
    signature_capacity: usize,
    signature_length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (chosen().cpb_sign_with_owner_key)(
            cipher_suite,
            private_key,
            private_key_length,
            random_bytes,
            random_length,
            content,
            content_length,
            signature,
            signature_capacity,
            signature_length,
        )
    }
}

pub unsafe extern "C" fn cpb_core_memory_size(config: *const cpb_core_config, size: *mut usize) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (chosen().cpb_core_memory_size)(config, size) }
}

pub unsafe extern "C" fn cpb_core_wipe(core: *mut cpb_core) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_wipe)(core) }
}

pub unsafe extern "C" fn cpb_core_set_diagnostics_mode(core: *mut cpb_core, mode: cpb_diagnostics_mode) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_set_diagnostics_mode)(core, mode) }
}

pub unsafe extern "C" fn cpb_core_add_entropy(core: *mut cpb_core, bytes: *const u8, length: usize) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_add_entropy)(core, bytes, length) }
}

pub unsafe extern "C" fn cpb_core_load_record(
    core: *mut cpb_core,
    record_kind: cpb_record_kind,
    record_index: u32,
    record_length: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_load_record)(core, record_kind, record_index, record_length, offset, bytes, length)
    }
}

pub unsafe extern "C" fn cpb_core_generate_device_key(
    core: *mut cpb_core,
    cipher_suite: cpb_cipher_suite,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_generate_device_key)(core, cipher_suite) }
}

pub unsafe extern "C" fn cpb_core_set_external_device_key(
    core: *mut cpb_core,
    cipher_suite: cpb_cipher_suite,
    public_key: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_set_external_device_key)(core, cipher_suite, public_key, length) }
}

pub unsafe extern "C" fn cpb_core_get_device_key(
    core: *const cpb_core,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_device_key)(core, buffer, capacity, length) }
}

pub unsafe extern "C" fn cpb_core_start_session(core: *mut cpb_core, now: u64) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_start_session)(core, now) }
}

pub unsafe extern "C" fn cpb_core_set_session_lifetime(core: *mut cpb_core, seconds: u32) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_set_session_lifetime)(core, seconds) }
}

pub unsafe extern "C" fn cpb_core_receive(
    core: *mut cpb_core,
    now: u64,
    from: *const cpb_transport_address,
    message_length: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_receive)(core, now, from, message_length, offset, bytes, length) }
}

pub unsafe extern "C" fn cpb_core_handle_timeout(core: *mut cpb_core, now: u64) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_handle_timeout)(core, now) }
}

pub unsafe extern "C" fn cpb_core_poll_deadline(core: *const cpb_core, deadline: *mut u64) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_poll_deadline)(core, deadline) }
}

pub unsafe extern "C" fn cpb_core_poll_transmit(core: *mut cpb_core, transmit: *mut cpb_transmit) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_poll_transmit)(core, transmit) }
}

pub unsafe extern "C" fn cpb_core_poll_store(core: *mut cpb_core, store: *mut cpb_store) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_poll_store)(core, store) }
}

pub unsafe extern "C" fn cpb_core_confirm_store(
    core: *mut cpb_core,
    store_id: u32,
    result: cpb_status,
    underlying_code: i32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_confirm_store)(core, store_id, result, underlying_code) }
}

pub unsafe extern "C" fn cpb_core_poll_event(core: *mut cpb_core, event: *mut cpb_event) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_poll_event)(core, event) }
}

pub unsafe extern "C" fn cpb_core_poll_log(core: *mut cpb_core, record: *mut cpb_log_record) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_poll_log)(core, record) }
}

pub unsafe extern "C" fn cpb_core_last_error(core: *const cpb_core, record: *mut cpb_log_record) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_last_error)(core, record) }
}

pub unsafe extern "C" fn cpb_core_poll_signature_request(
    core: *mut cpb_core,
    request: *mut cpb_signature_request,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_poll_signature_request)(core, request) }
}

pub unsafe extern "C" fn cpb_core_supply_signature(
    core: *mut cpb_core,
    request_id: u32,
    signature: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_supply_signature)(core, request_id, signature, length) }
}

pub unsafe extern "C" fn cpb_core_cancel_signature_request(core: *mut cpb_core, request_id: u32) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_cancel_signature_request)(core, request_id) }
}

pub unsafe extern "C" fn cpb_core_get_state(core: *const cpb_core, state: *mut cpb_core_state) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_state)(core, state) }
}

pub unsafe extern "C" fn cpb_core_get_peer(
    core: *const cpb_core,
    position: u32,
    peer: *mut cpb_peer_state,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_peer)(core, position, peer) }
}

pub unsafe extern "C" fn cpb_core_get_peer_address(
    core: *const cpb_core,
    device: *const cpb_key_reference,
    position: u32,
    address: *mut cpb_transport_address,
    last_received: *mut u64,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_peer_address)(core, device, position, address, last_received) }
}

pub unsafe extern "C" fn cpb_core_open_transfer(
    core: *mut cpb_core,
    now: u64,
    receiver: *const cpb_key_reference,
    max_transfer_length: u32,
    application_protocol: u16,
    transfer_number: *mut u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_open_transfer)(
            core,
            now,
            receiver,
            max_transfer_length,
            application_protocol,
            transfer_number,
        )
    }
}

pub unsafe extern "C" fn cpb_core_send_data(
    core: *mut cpb_core,
    now: u64,
    receiver: *const cpb_key_reference,
    transfer_number: u32,
    packet_number: u32,
    end_of_transfer: bool,
    payload: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_send_data)(
            core,
            now,
            receiver,
            transfer_number,
            packet_number,
            end_of_transfer,
            payload,
            length,
        )
    }
}

pub unsafe extern "C" fn cpb_core_cancel_transfer(
    core: *mut cpb_core,
    now: u64,
    receiver: *const cpb_key_reference,
    transfer_number: u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_cancel_transfer)(core, now, receiver, transfer_number) }
}

pub unsafe extern "C" fn cpb_core_set_receive_limit(
    core: *mut cpb_core,
    application_protocol: u16,
    max_packets: u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_set_receive_limit)(core, application_protocol, max_packets) }
}

pub unsafe extern "C" fn cpb_core_forget_transfers(
    core: *mut cpb_core,
    sender: *const cpb_key_reference,
    threshold: u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_forget_transfers)(core, sender, threshold) }
}

pub unsafe extern "C" fn cpb_core_forget_packets(
    core: *mut cpb_core,
    sender: *const cpb_key_reference,
    transfer_number: u32,
    threshold: u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_forget_packets)(core, sender, transfer_number, threshold) }
}

pub unsafe extern "C" fn cpb_core_suspend_member(
    core: *mut cpb_core,
    now: u64,
    member: *const cpb_key_reference,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_suspend_member)(core, now, member) }
}

pub unsafe extern "C" fn cpb_core_cancel_suspension(
    core: *mut cpb_core,
    now: u64,
    member: *const cpb_key_reference,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_cancel_suspension)(core, now, member) }
}

pub unsafe extern "C" fn cpb_core_certify_group_state(core: *mut cpb_core, now: u64) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_certify_group_state)(core, now) }
}

pub unsafe extern "C" fn cpb_core_issue_bootstrapping_code(
    core: *mut cpb_core,
    now: u64,
    valid_seconds: u32,
    new_device: *const cpb_key_reference,
    code: *mut u8,
    capacity: usize,
    length: *mut usize,
    code_id: *mut u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_issue_bootstrapping_code)(
            core,
            now,
            valid_seconds,
            new_device,
            code,
            capacity,
            length,
            code_id,
        )
    }
}

pub unsafe extern "C" fn cpb_core_accept_bootstrapping_code(
    core: *mut cpb_core,
    now: u64,
    valid_seconds: u32,
    code: *const u8,
    length: usize,
    code_id: *mut u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_accept_bootstrapping_code)(core, now, valid_seconds, code, length, code_id) }
}

pub unsafe extern "C" fn cpb_core_issue_device_bootstrapping_code(
    core: *mut cpb_core,
    code: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_issue_device_bootstrapping_code)(core, code, capacity, length) }
}

pub unsafe extern "C" fn cpb_core_start_bootstrapping(
    core: *mut cpb_core,
    now: u64,
    code: *const u8,
    code_length: usize,
    proposed_display_name: *const u8,
    name_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_start_bootstrapping)(core, now, code, code_length, proposed_display_name, name_length)
    }
}

pub unsafe extern "C" fn cpb_core_issue_short_code(
    core: *mut cpb_core,
    pbkdf_iterations: u32,
    digits: *mut core::ffi::c_char,
    capacity: usize,
    length: *mut usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_issue_short_code)(core, pbkdf_iterations, digits, capacity, length) }
}

pub unsafe extern "C" fn cpb_core_open_short_code_window(
    core: *mut cpb_core,
    now: u64,
    window_seconds: u32,
    proposed_display_name: *const u8,
    name_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_open_short_code_window)(core, now, window_seconds, proposed_display_name, name_length)
    }
}

pub unsafe extern "C" fn cpb_core_close_short_code_window(core: *mut cpb_core, now: u64) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_close_short_code_window)(core, now) }
}

pub unsafe extern "C" fn cpb_core_enter_short_code(
    core: *mut cpb_core,
    now: u64,
    valid_seconds: u32,
    digits: *const core::ffi::c_char,
    length: usize,
    code_id: *mut u32,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_enter_short_code)(core, now, valid_seconds, digits, length, code_id) }
}

pub unsafe extern "C" fn cpb_core_revoke_bootstrapping_code(core: *mut cpb_core, now: u64, code_id: u32) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_revoke_bootstrapping_code)(core, now, code_id) }
}

pub unsafe extern "C" fn cpb_core_set_code_note(
    core: *mut cpb_core,
    code_id: u32,
    note: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_set_code_note)(core, code_id, note, length) }
}

pub unsafe extern "C" fn cpb_core_create_group(
    core: *mut cpb_core,
    cipher_suite: cpb_cipher_suite,
    confirming_key: *const u8,
    confirming_key_length: usize,
    recovery_key: *const u8,
    recovery_key_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_create_group)(
            core,
            cipher_suite,
            confirming_key,
            confirming_key_length,
            recovery_key,
            recovery_key_length,
        )
    }
}

pub unsafe extern "C" fn cpb_core_take_group_copy(
    core: *mut cpb_core,
    now: u64,
    copy_length: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
    recovery_key: *const u8,
    recovery_key_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_take_group_copy)(
            core,
            now,
            copy_length,
            offset,
            bytes,
            length,
            recovery_key,
            recovery_key_length,
        )
    }
}

pub unsafe extern "C" fn cpb_core_get_admission_request(
    core: *const cpb_core,
    position: u32,
    request: *mut cpb_admission_request,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_admission_request)(core, position, request) }
}

pub unsafe extern "C" fn cpb_core_drop_admission_request(
    core: *mut cpb_core,
    code_number: *const u8,
    length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_drop_admission_request)(core, code_number, length) }
}

pub unsafe extern "C" fn cpb_core_draft_begin(core: *mut cpb_core) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_draft_begin)(core) }
}

pub unsafe extern "C" fn cpb_core_draft_add_member(
    core: *mut cpb_core,
    code_number: *const u8,
    code_number_length: usize,
    display_name: *const u8,
    name_length: usize,
    line_index: *mut u16,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_draft_add_member)(
            core,
            code_number,
            code_number_length,
            display_name,
            name_length,
            line_index,
        )
    }
}

pub unsafe extern "C" fn cpb_core_draft_remove_member(
    core: *mut cpb_core,
    device: *const cpb_key_reference,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_draft_remove_member)(core, device) }
}

pub unsafe extern "C" fn cpb_core_get_group_state(
    core: *const cpb_core,
    source: cpb_group_state_source,
    group_state: *mut cpb_group_state,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_group_state)(core, source, group_state) }
}

pub unsafe extern "C" fn cpb_core_get_group_state_line(
    core: *const cpb_core,
    source: cpb_group_state_source,
    line_index: u16,
    line: *mut cpb_group_state_line,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_group_state_line)(core, source, line_index, line) }
}

pub unsafe extern "C" fn cpb_core_get_permissions(
    core: *const cpb_core,
    source: cpb_group_state_source,
    sender_line: u16,
    first_receiver_line: u16,
    run: *mut cpb_permission_run,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_get_permissions)(core, source, sender_line, first_receiver_line, run) }
}

pub unsafe extern "C" fn cpb_core_draft_find_member(
    core: *const cpb_core,
    device: *const cpb_key_reference,
    line_index: *mut u16,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_draft_find_member)(core, device, line_index) }
}

pub unsafe extern "C" fn cpb_core_draft_set_permissions(
    core: *mut cpb_core,
    sender_line: u16,
    first_receiver_line: u16,
    receiver_count: u16,
    allowed: bool,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_draft_set_permissions)(
            core,
            sender_line,
            first_receiver_line,
            receiver_count,
            allowed,
        )
    }
}

pub unsafe extern "C" fn cpb_core_draft_set_session_lifetime(core: *mut cpb_core, seconds: u32) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_draft_set_session_lifetime)(core, seconds) }
}

pub unsafe extern "C" fn cpb_core_draft_set_group_name(
    core: *mut cpb_core,
    display_name: *const u8,
    name_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_draft_set_group_name)(core, display_name, name_length) }
}

pub unsafe extern "C" fn cpb_core_draft_set_application_data_hash(
    core: *mut cpb_core,
    hash: *const u8,
    hash_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_draft_set_application_data_hash)(core, hash, hash_length) }
}

pub unsafe extern "C" fn cpb_core_approve_draft(
    core: *mut cpb_core,
    now: u64,
    owner_key: *const u8,
    owner_key_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_approve_draft)(core, now, owner_key, owner_key_length) }
}

pub unsafe extern "C" fn cpb_core_update_owner_key(
    core: *mut cpb_core,
    now: u64,
    recovery_key: *const u8,
    recovery_key_length: usize,
    new_recovery_key: *const u8,
    new_recovery_key_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe {
        (of_object(core).cpb_core_update_owner_key)(
            core,
            now,
            recovery_key,
            recovery_key_length,
            new_recovery_key,
            new_recovery_key_length,
        )
    }
}

pub unsafe extern "C" fn cpb_core_sign_group_closure(
    core: *mut cpb_core,
    recovery_key: *const u8,
    recovery_key_length: usize,
) -> cpb_status {
    // SAFETY: the caller keeps to the header, as with the function called here.
    unsafe { (of_object(core).cpb_core_sign_group_closure)(core, recovery_key, recovery_key_length) }
}
