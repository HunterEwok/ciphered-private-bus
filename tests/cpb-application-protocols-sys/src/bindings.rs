// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

// Written by tools/make_ffi.py from include/cpb_application_protocols.toml; do not edit by hand.

#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    missing_docs,
    missing_debug_implementations,
    clippy::all,
    clippy::pedantic
)]

use cpb_sys::*;

// ---------------------------------------------------------------- constants

pub const CPB_PROTOCOLS_API_VERSION_MAJOR: u32 = 0;
pub const CPB_PROTOCOLS_API_VERSION_MINOR: u32 = 1;
pub const CPB_PROTOCOLS_API_VERSION_PATCH: u32 = 0;
pub const CPB_EXCHANGE_HEADER_LENGTH: u32 = 9;
pub const CPB_REQUEST_HEADER_LENGTH: u32 = 17;
pub const CPB_MAX_DIAGNOSTIC_LENGTH: u32 = 255;
pub const CPB_MAX_ECHO_DATA_LENGTH: u32 = 1007;
pub const CPB_MAX_DESCRIPTION_TEXT_LENGTH: u32 = 128;
pub const CPB_APPEARANCE_NOT_STATED: u32 = 0;
pub const CPB_MAX_OS_NAME_LENGTH: u32 = 32;
pub const CPB_MAX_OS_VERSION_LENGTH: u32 = 32;
pub const CPB_MAX_ASKED_PROTOCOLS: u32 = 127;
pub const CPB_TRANSFER_LENGTH_NOT_STATED: u32 = 0;
pub const CPB_MAX_PRIVATE_NAME_LENGTH: u32 = 255;
pub const CPB_MAX_OBJECT_TEXT_LENGTH: u32 = 255;
pub const CPB_APPLICATION_DATA_SALT_LENGTH: u32 = 32;
pub const CPB_MAX_APPLICATION_DATA_ENTRY_NAME_LENGTH: u32 = 255;
pub const CPB_MAX_APPLICATION_DATA_LENGTH: u32 = 65569;
pub const CPB_MAX_MEMBERSHIP_RECORD_LENGTH: u32 = 140;
pub const CPB_PROTOCOLS_API_VERSION: u32 = (CPB_PROTOCOLS_API_VERSION_MAJOR << CPB_API_VERSION_MAJOR_SHIFT)
    | (CPB_PROTOCOLS_API_VERSION_MINOR << CPB_API_VERSION_MINOR_SHIFT)
    | CPB_PROTOCOLS_API_VERSION_PATCH;

// ------------------------------------------------------------- enumerations

/// `cpb_protocols_status` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_protocols_status(pub u32);

impl cpb_protocols_status {
    pub const CPB_PROTOCOLS_STATUS_OK: Self = Self(0);
    pub const CPB_PROTOCOLS_STATUS_EMPTY: Self = Self(1);
    pub const CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT: Self = Self(2);
    pub const CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL: Self = Self(3);
    pub const CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY: Self = Self(4);
    pub const CPB_PROTOCOLS_STATUS_WRONG_STATE: Self = Self(5);
    pub const CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL: Self = Self(6);
    pub const CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL: Self = Self(7);
    pub const CPB_PROTOCOLS_STATUS_INVALID_DEFINITION: Self = Self(8);
    pub const CPB_PROTOCOLS_STATUS_TOO_LONG: Self = Self(9);
    pub const CPB_PROTOCOLS_STATUS_NO_ROOM: Self = Self(10);
    pub const CPB_PROTOCOLS_STATUS_NOT_HELD: Self = Self(11);
    pub const CPB_PROTOCOLS_STATUS_STILL_SENDING: Self = Self(12);
    pub const CPB_PROTOCOLS_STATUS_ALREADY_DECIDED: Self = Self(13);
    pub const CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE: Self = Self(14);
    pub const CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED: Self = Self(15);
    pub const CPB_PROTOCOLS_STATUS_NOT_READY: Self = Self(16);
    pub const CPB_PROTOCOLS_STATUS_NO_PEER_SESSION: Self = Self(17);
    pub const CPB_PROTOCOLS_STATUS_SUSPENDED: Self = Self(18);
    pub const CPB_PROTOCOLS_STATUS_PEER_SUSPENDED: Self = Self(19);
    pub const CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED: Self = Self(20);
    pub const CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED: Self = Self(21);
    pub const CPB_PROTOCOLS_STATUS_NOT_PERMITTED: Self = Self(22);
    pub const CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED: Self = Self(23);
    pub const CPB_PROTOCOLS_STATUS_CORE_BUSY: Self = Self(24);
    pub const CPB_PROTOCOLS_STATUS_CORE_REFUSED: Self = Self(25);
    pub const CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT: Self = Self(26);
    pub const CPB_PROTOCOLS_STATUS_NOT_HOST: Self = Self(27);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 28] = [
        Self::CPB_PROTOCOLS_STATUS_OK,
        Self::CPB_PROTOCOLS_STATUS_EMPTY,
        Self::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
        Self::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL,
        Self::CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY,
        Self::CPB_PROTOCOLS_STATUS_WRONG_STATE,
        Self::CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL,
        Self::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL,
        Self::CPB_PROTOCOLS_STATUS_INVALID_DEFINITION,
        Self::CPB_PROTOCOLS_STATUS_TOO_LONG,
        Self::CPB_PROTOCOLS_STATUS_NO_ROOM,
        Self::CPB_PROTOCOLS_STATUS_NOT_HELD,
        Self::CPB_PROTOCOLS_STATUS_STILL_SENDING,
        Self::CPB_PROTOCOLS_STATUS_ALREADY_DECIDED,
        Self::CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE,
        Self::CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED,
        Self::CPB_PROTOCOLS_STATUS_NOT_READY,
        Self::CPB_PROTOCOLS_STATUS_NO_PEER_SESSION,
        Self::CPB_PROTOCOLS_STATUS_SUSPENDED,
        Self::CPB_PROTOCOLS_STATUS_PEER_SUSPENDED,
        Self::CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED,
        Self::CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED,
        Self::CPB_PROTOCOLS_STATUS_NOT_PERMITTED,
        Self::CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED,
        Self::CPB_PROTOCOLS_STATUS_CORE_BUSY,
        Self::CPB_PROTOCOLS_STATUS_CORE_REFUSED,
        Self::CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT,
        Self::CPB_PROTOCOLS_STATUS_NOT_HOST,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_PROTOCOLS_STATUS_OK"),
            1 => Some("CPB_PROTOCOLS_STATUS_EMPTY"),
            2 => Some("CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT"),
            3 => Some("CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL"),
            4 => Some("CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY"),
            5 => Some("CPB_PROTOCOLS_STATUS_WRONG_STATE"),
            6 => Some("CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL"),
            7 => Some("CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL"),
            8 => Some("CPB_PROTOCOLS_STATUS_INVALID_DEFINITION"),
            9 => Some("CPB_PROTOCOLS_STATUS_TOO_LONG"),
            10 => Some("CPB_PROTOCOLS_STATUS_NO_ROOM"),
            11 => Some("CPB_PROTOCOLS_STATUS_NOT_HELD"),
            12 => Some("CPB_PROTOCOLS_STATUS_STILL_SENDING"),
            13 => Some("CPB_PROTOCOLS_STATUS_ALREADY_DECIDED"),
            14 => Some("CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE"),
            15 => Some("CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED"),
            16 => Some("CPB_PROTOCOLS_STATUS_NOT_READY"),
            17 => Some("CPB_PROTOCOLS_STATUS_NO_PEER_SESSION"),
            18 => Some("CPB_PROTOCOLS_STATUS_SUSPENDED"),
            19 => Some("CPB_PROTOCOLS_STATUS_PEER_SUSPENDED"),
            20 => Some("CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED"),
            21 => Some("CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED"),
            22 => Some("CPB_PROTOCOLS_STATUS_NOT_PERMITTED"),
            23 => Some("CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED"),
            24 => Some("CPB_PROTOCOLS_STATUS_CORE_BUSY"),
            25 => Some("CPB_PROTOCOLS_STATUS_CORE_REFUSED"),
            26 => Some("CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT"),
            27 => Some("CPB_PROTOCOLS_STATUS_NOT_HOST"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_protocols_status {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_protocols_status({})", self.0),
        }
    }
}

/// `cpb_application_protocol` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_application_protocol(pub u32);

impl cpb_application_protocol {
    pub const CPB_APPLICATION_PROTOCOL_ECHO: Self = Self(1);
    pub const CPB_APPLICATION_PROTOCOL_DEVICE_DESCRIPTION: Self = Self(2);
    pub const CPB_APPLICATION_PROTOCOL_TRANSFER_RECEIPT: Self = Self(3);
    pub const CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER: Self = Self(4);
    pub const CPB_APPLICATION_PROTOCOL_MEMBERSHIP_REQUEST: Self = Self(5);
    pub const CPB_APPLICATION_PROTOCOL_PRIVATE_USE_FIRST: Self = Self(61440);
    pub const CPB_APPLICATION_PROTOCOL_PRIVATE_USE_LAST: Self = Self(65535);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 7] = [
        Self::CPB_APPLICATION_PROTOCOL_ECHO,
        Self::CPB_APPLICATION_PROTOCOL_DEVICE_DESCRIPTION,
        Self::CPB_APPLICATION_PROTOCOL_TRANSFER_RECEIPT,
        Self::CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER,
        Self::CPB_APPLICATION_PROTOCOL_MEMBERSHIP_REQUEST,
        Self::CPB_APPLICATION_PROTOCOL_PRIVATE_USE_FIRST,
        Self::CPB_APPLICATION_PROTOCOL_PRIVATE_USE_LAST,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_APPLICATION_PROTOCOL_ECHO"),
            2 => Some("CPB_APPLICATION_PROTOCOL_DEVICE_DESCRIPTION"),
            3 => Some("CPB_APPLICATION_PROTOCOL_TRANSFER_RECEIPT"),
            4 => Some("CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER"),
            5 => Some("CPB_APPLICATION_PROTOCOL_MEMBERSHIP_REQUEST"),
            61440 => Some("CPB_APPLICATION_PROTOCOL_PRIVATE_USE_FIRST"),
            65535 => Some("CPB_APPLICATION_PROTOCOL_PRIVATE_USE_LAST"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_application_protocol {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_application_protocol({})", self.0),
        }
    }
}

/// `cpb_protocol_form` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_protocol_form(pub u32);

impl cpb_protocol_form {
    pub const CPB_PROTOCOL_FORM_REQUEST_RESPONSE: Self = Self(1);
    pub const CPB_PROTOCOL_FORM_OTHER: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_PROTOCOL_FORM_REQUEST_RESPONSE, Self::CPB_PROTOCOL_FORM_OTHER];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_PROTOCOL_FORM_REQUEST_RESPONSE"),
            2 => Some("CPB_PROTOCOL_FORM_OTHER"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_protocol_form {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_protocol_form({})", self.0),
        }
    }
}

/// `cpb_request_mode` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_request_mode(pub u32);

impl cpb_request_mode {
    pub const CPB_REQUEST_MODE_NOT_TOLD: Self = Self(0);
    pub const CPB_REQUEST_MODE_IDEMPOTENT: Self = Self(1);
    pub const CPB_REQUEST_MODE_AT_MOST_ONCE: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_REQUEST_MODE_NOT_TOLD, Self::CPB_REQUEST_MODE_IDEMPOTENT, Self::CPB_REQUEST_MODE_AT_MOST_ONCE];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_REQUEST_MODE_NOT_TOLD"),
            1 => Some("CPB_REQUEST_MODE_IDEMPOTENT"),
            2 => Some("CPB_REQUEST_MODE_AT_MOST_ONCE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_request_mode {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_request_mode({})", self.0),
        }
    }
}

/// `cpb_notifications_taken` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_notifications_taken(pub u32);

impl cpb_notifications_taken {
    pub const CPB_NOTIFICATIONS_TAKEN_NONE: Self = Self(0);
    pub const CPB_NOTIFICATIONS_TAKEN_EVERY: Self = Self(1);
    pub const CPB_NOTIFICATIONS_TAKEN_ONCE_EACH: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] = [
        Self::CPB_NOTIFICATIONS_TAKEN_NONE,
        Self::CPB_NOTIFICATIONS_TAKEN_EVERY,
        Self::CPB_NOTIFICATIONS_TAKEN_ONCE_EACH,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_NOTIFICATIONS_TAKEN_NONE"),
            1 => Some("CPB_NOTIFICATIONS_TAKEN_EVERY"),
            2 => Some("CPB_NOTIFICATIONS_TAKEN_ONCE_EACH"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_notifications_taken {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_notifications_taken({})", self.0),
        }
    }
}

/// `cpb_exchange_outcome` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_exchange_outcome(pub u32);

impl cpb_exchange_outcome {
    pub const CPB_EXCHANGE_OUTCOME_RESPONSE: Self = Self(1);
    pub const CPB_EXCHANGE_OUTCOME_ECHO: Self = Self(2);
    pub const CPB_EXCHANGE_OUTCOME_DESCRIPTION: Self = Self(3);
    pub const CPB_EXCHANGE_OUTCOME_RECEIPT: Self = Self(4);
    pub const CPB_EXCHANGE_OUTCOME_ERROR: Self = Self(5);
    pub const CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD: Self = Self(6);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 6] = [
        Self::CPB_EXCHANGE_OUTCOME_RESPONSE,
        Self::CPB_EXCHANGE_OUTCOME_ECHO,
        Self::CPB_EXCHANGE_OUTCOME_DESCRIPTION,
        Self::CPB_EXCHANGE_OUTCOME_RECEIPT,
        Self::CPB_EXCHANGE_OUTCOME_ERROR,
        Self::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_EXCHANGE_OUTCOME_RESPONSE"),
            2 => Some("CPB_EXCHANGE_OUTCOME_ECHO"),
            3 => Some("CPB_EXCHANGE_OUTCOME_DESCRIPTION"),
            4 => Some("CPB_EXCHANGE_OUTCOME_RECEIPT"),
            5 => Some("CPB_EXCHANGE_OUTCOME_ERROR"),
            6 => Some("CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_exchange_outcome {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_exchange_outcome({})", self.0),
        }
    }
}

/// `cpb_exchange_error_code` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_exchange_error_code(pub u32);

impl cpb_exchange_error_code {
    pub const CPB_EXCHANGE_ERROR_MALFORMED_REQUEST: Self = Self(1);
    pub const CPB_EXCHANGE_ERROR_NOT_SUPPORTED: Self = Self(2);
    pub const CPB_EXCHANGE_ERROR_NOT_ALLOWED: Self = Self(3);
    pub const CPB_EXCHANGE_ERROR_REQUEST_TOO_LONG: Self = Self(4);
    pub const CPB_EXCHANGE_ERROR_BUSY: Self = Self(5);
    pub const CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG: Self = Self(6);
    pub const CPB_EXCHANGE_ERROR_EXECUTION_FAILED: Self = Self(7);
    pub const CPB_EXCHANGE_ERROR_RESPONSE_NOT_KEPT: Self = Self(8);
    pub const CPB_EXCHANGE_ERROR_OUTCOME_UNKNOWN: Self = Self(9);
    pub const CPB_EXCHANGE_ERROR_PROTOCOL_SPECIFIC_FIRST: Self = Self(32768);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 10] = [
        Self::CPB_EXCHANGE_ERROR_MALFORMED_REQUEST,
        Self::CPB_EXCHANGE_ERROR_NOT_SUPPORTED,
        Self::CPB_EXCHANGE_ERROR_NOT_ALLOWED,
        Self::CPB_EXCHANGE_ERROR_REQUEST_TOO_LONG,
        Self::CPB_EXCHANGE_ERROR_BUSY,
        Self::CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG,
        Self::CPB_EXCHANGE_ERROR_EXECUTION_FAILED,
        Self::CPB_EXCHANGE_ERROR_RESPONSE_NOT_KEPT,
        Self::CPB_EXCHANGE_ERROR_OUTCOME_UNKNOWN,
        Self::CPB_EXCHANGE_ERROR_PROTOCOL_SPECIFIC_FIRST,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_EXCHANGE_ERROR_MALFORMED_REQUEST"),
            2 => Some("CPB_EXCHANGE_ERROR_NOT_SUPPORTED"),
            3 => Some("CPB_EXCHANGE_ERROR_NOT_ALLOWED"),
            4 => Some("CPB_EXCHANGE_ERROR_REQUEST_TOO_LONG"),
            5 => Some("CPB_EXCHANGE_ERROR_BUSY"),
            6 => Some("CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG"),
            7 => Some("CPB_EXCHANGE_ERROR_EXECUTION_FAILED"),
            8 => Some("CPB_EXCHANGE_ERROR_RESPONSE_NOT_KEPT"),
            9 => Some("CPB_EXCHANGE_ERROR_OUTCOME_UNKNOWN"),
            32768 => Some("CPB_EXCHANGE_ERROR_PROTOCOL_SPECIFIC_FIRST"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_exchange_error_code {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_exchange_error_code({})", self.0),
        }
    }
}

/// `cpb_request_execution` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_request_execution(pub u32);

impl cpb_request_execution {
    pub const CPB_REQUEST_EXECUTION_NOT_EXECUTED: Self = Self(1);
    pub const CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED: Self = Self(2);
    pub const CPB_REQUEST_EXECUTION_EXECUTED: Self = Self(3);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] = [
        Self::CPB_REQUEST_EXECUTION_NOT_EXECUTED,
        Self::CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED,
        Self::CPB_REQUEST_EXECUTION_EXECUTED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_REQUEST_EXECUTION_NOT_EXECUTED"),
            2 => Some("CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED"),
            3 => Some("CPB_REQUEST_EXECUTION_EXECUTED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_request_execution {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_request_execution({})", self.0),
        }
    }
}

/// `cpb_transfer_receipt` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_transfer_receipt(pub u32);

impl cpb_transfer_receipt {
    pub const CPB_TRANSFER_RECEIPT_COMPLETE: Self = Self(1);
    pub const CPB_TRANSFER_RECEIPT_INCOMPLETE: Self = Self(2);
    pub const CPB_TRANSFER_RECEIPT_UNKNOWN: Self = Self(3);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] = [
        Self::CPB_TRANSFER_RECEIPT_COMPLETE,
        Self::CPB_TRANSFER_RECEIPT_INCOMPLETE,
        Self::CPB_TRANSFER_RECEIPT_UNKNOWN,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_TRANSFER_RECEIPT_COMPLETE"),
            2 => Some("CPB_TRANSFER_RECEIPT_INCOMPLETE"),
            3 => Some("CPB_TRANSFER_RECEIPT_UNKNOWN"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_transfer_receipt {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_transfer_receipt({})", self.0),
        }
    }
}

/// `cpb_exchange_cause_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_exchange_cause_kind(pub u32);

impl cpb_exchange_cause_kind {
    pub const CPB_EXCHANGE_CAUSE_NONE: Self = Self(0);
    pub const CPB_EXCHANGE_CAUSE_REQUEST_CUT: Self = Self(1);
    pub const CPB_EXCHANGE_CAUSE_RESPONSE_CUT: Self = Self(2);
    pub const CPB_EXCHANGE_CAUSE_REQUEST_REFUSED: Self = Self(3);
    pub const CPB_EXCHANGE_CAUSE_TRANSFERS_RESTARTED: Self = Self(4);
    pub const CPB_EXCHANGE_CAUSE_PEER_RESTARTED: Self = Self(5);
    pub const CPB_EXCHANGE_CAUSE_PEER_KEY_REVOKED: Self = Self(6);
    pub const CPB_EXCHANGE_CAUSE_PEER_KEY_COPIED: Self = Self(7);
    pub const CPB_EXCHANGE_CAUSE_PEER_SUSPENDED: Self = Self(8);
    pub const CPB_EXCHANGE_CAUSE_SUSPENDED: Self = Self(9);
    pub const CPB_EXCHANGE_CAUSE_STOPPED: Self = Self(10);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 11] = [
        Self::CPB_EXCHANGE_CAUSE_NONE,
        Self::CPB_EXCHANGE_CAUSE_REQUEST_CUT,
        Self::CPB_EXCHANGE_CAUSE_RESPONSE_CUT,
        Self::CPB_EXCHANGE_CAUSE_REQUEST_REFUSED,
        Self::CPB_EXCHANGE_CAUSE_TRANSFERS_RESTARTED,
        Self::CPB_EXCHANGE_CAUSE_PEER_RESTARTED,
        Self::CPB_EXCHANGE_CAUSE_PEER_KEY_REVOKED,
        Self::CPB_EXCHANGE_CAUSE_PEER_KEY_COPIED,
        Self::CPB_EXCHANGE_CAUSE_PEER_SUSPENDED,
        Self::CPB_EXCHANGE_CAUSE_SUSPENDED,
        Self::CPB_EXCHANGE_CAUSE_STOPPED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_EXCHANGE_CAUSE_NONE"),
            1 => Some("CPB_EXCHANGE_CAUSE_REQUEST_CUT"),
            2 => Some("CPB_EXCHANGE_CAUSE_RESPONSE_CUT"),
            3 => Some("CPB_EXCHANGE_CAUSE_REQUEST_REFUSED"),
            4 => Some("CPB_EXCHANGE_CAUSE_TRANSFERS_RESTARTED"),
            5 => Some("CPB_EXCHANGE_CAUSE_PEER_RESTARTED"),
            6 => Some("CPB_EXCHANGE_CAUSE_PEER_KEY_REVOKED"),
            7 => Some("CPB_EXCHANGE_CAUSE_PEER_KEY_COPIED"),
            8 => Some("CPB_EXCHANGE_CAUSE_PEER_SUSPENDED"),
            9 => Some("CPB_EXCHANGE_CAUSE_SUSPENDED"),
            10 => Some("CPB_EXCHANGE_CAUSE_STOPPED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_exchange_cause_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_exchange_cause_kind({})", self.0),
        }
    }
}

/// `cpb_protocols_event_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_protocols_event_kind(pub u32);

impl cpb_protocols_event_kind {
    pub const CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED: Self = Self(1);
    pub const CPB_PROTOCOLS_EVENT_REQUEST: Self = Self(2);
    pub const CPB_PROTOCOLS_EVENT_NOTIFICATION: Self = Self(3);
    pub const CPB_PROTOCOLS_EVENT_DESCRIPTION: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 4] = [
        Self::CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED,
        Self::CPB_PROTOCOLS_EVENT_REQUEST,
        Self::CPB_PROTOCOLS_EVENT_NOTIFICATION,
        Self::CPB_PROTOCOLS_EVENT_DESCRIPTION,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED"),
            2 => Some("CPB_PROTOCOLS_EVENT_REQUEST"),
            3 => Some("CPB_PROTOCOLS_EVENT_NOTIFICATION"),
            4 => Some("CPB_PROTOCOLS_EVENT_DESCRIPTION"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_protocols_event_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_protocols_event_kind({})", self.0),
        }
    }
}

/// `cpb_protocols_log_cause` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_protocols_log_cause(pub u32);

impl cpb_protocols_log_cause {
    pub const CPB_PROTOCOLS_LOG_UNREADABLE_MESSAGE: Self = Self(1);
    pub const CPB_PROTOCOLS_LOG_UNREADABLE_REQUEST: Self = Self(2);
    pub const CPB_PROTOCOLS_LOG_PROTOCOL_NOT_TAKEN: Self = Self(3);
    pub const CPB_PROTOCOLS_LOG_CANNOT_ANSWER: Self = Self(4);
    pub const CPB_PROTOCOLS_LOG_ALREADY_EXECUTING: Self = Self(5);
    pub const CPB_PROTOCOLS_LOG_RESPONSE_STILL_SENDING: Self = Self(6);
    pub const CPB_PROTOCOLS_LOG_NO_ROOM_FOR_SOURCE: Self = Self(7);
    pub const CPB_PROTOCOLS_LOG_SESSION_BEGAN_BEFORE: Self = Self(8);
    pub const CPB_PROTOCOLS_LOG_NO_ROOM_FOR_ANSWER: Self = Self(9);
    pub const CPB_PROTOCOLS_LOG_MODE_NOT_TOLD: Self = Self(10);
    pub const CPB_PROTOCOLS_LOG_REQUEST_TOO_LONG: Self = Self(11);
    pub const CPB_PROTOCOLS_LOG_NO_ROOM_FOR_REQUEST: Self = Self(12);
    pub const CPB_PROTOCOLS_LOG_PACKET_NOT_FULL: Self = Self(13);
    pub const CPB_PROTOCOLS_LOG_MALFORMED_BODY: Self = Self(14);
    pub const CPB_PROTOCOLS_LOG_DESCRIPTION_TOO_LONG: Self = Self(15);
    pub const CPB_PROTOCOLS_LOG_RESPONSE_TOO_LONG: Self = Self(16);
    pub const CPB_PROTOCOLS_LOG_RESPONSE_NOT_KEPT: Self = Self(17);
    pub const CPB_PROTOCOLS_LOG_OLD_REQUEST: Self = Self(18);
    pub const CPB_PROTOCOLS_LOG_ANSWERED_WITH_ERROR: Self = Self(19);
    pub const CPB_PROTOCOLS_LOG_NO_SUCH_EXCHANGE: Self = Self(20);
    pub const CPB_PROTOCOLS_LOG_RESPONSE_NOT_UNDERSTOOD: Self = Self(21);
    pub const CPB_PROTOCOLS_LOG_NOTIFICATION_NOT_TAKEN: Self = Self(22);
    pub const CPB_PROTOCOLS_LOG_NOTIFICATION_TOO_LONG: Self = Self(23);
    pub const CPB_PROTOCOLS_LOG_NOTIFICATION_TAKEN_BEFORE: Self = Self(24);
    pub const CPB_PROTOCOLS_LOG_MESSAGE_GIVEN_UP: Self = Self(25);
    pub const CPB_PROTOCOLS_LOG_NO_ROOM_FOR_MESSAGE: Self = Self(26);
    pub const CPB_PROTOCOLS_LOG_NOT_SENT: Self = Self(27);
    pub const CPB_PROTOCOLS_LOG_TRANSFER_NOT_FORGOTTEN: Self = Self(28);
    pub const CPB_PROTOCOLS_LOG_OPERATION_NOT_SUPPORTED: Self = Self(29);
    pub const CPB_PROTOCOLS_LOG_MALFORMED_APPLICATION_DATA: Self = Self(30);
    pub const CPB_PROTOCOLS_LOG_NOT_HOST: Self = Self(31);
    pub const CPB_PROTOCOLS_LOG_MEMBERSHIP_NOT_ALLOWED: Self = Self(32);
    pub const CPB_PROTOCOLS_LOG_CODE_UNDECIDED: Self = Self(33);
    pub const CPB_PROTOCOLS_LOG_CODE_OPEN_ALREADY: Self = Self(34);
    pub const CPB_PROTOCOLS_LOG_NO_ROOM_FOR_CODE: Self = Self(35);
    pub const CPB_PROTOCOLS_LOG_CODE_NOT_OPENED: Self = Self(36);
    pub const CPB_PROTOCOLS_LOG_RECORD_NOT_STORED: Self = Self(37);
    pub const CPB_PROTOCOLS_LOG_SUSPENSION_NOT_CHANGED: Self = Self(38);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 38] = [
        Self::CPB_PROTOCOLS_LOG_UNREADABLE_MESSAGE,
        Self::CPB_PROTOCOLS_LOG_UNREADABLE_REQUEST,
        Self::CPB_PROTOCOLS_LOG_PROTOCOL_NOT_TAKEN,
        Self::CPB_PROTOCOLS_LOG_CANNOT_ANSWER,
        Self::CPB_PROTOCOLS_LOG_ALREADY_EXECUTING,
        Self::CPB_PROTOCOLS_LOG_RESPONSE_STILL_SENDING,
        Self::CPB_PROTOCOLS_LOG_NO_ROOM_FOR_SOURCE,
        Self::CPB_PROTOCOLS_LOG_SESSION_BEGAN_BEFORE,
        Self::CPB_PROTOCOLS_LOG_NO_ROOM_FOR_ANSWER,
        Self::CPB_PROTOCOLS_LOG_MODE_NOT_TOLD,
        Self::CPB_PROTOCOLS_LOG_REQUEST_TOO_LONG,
        Self::CPB_PROTOCOLS_LOG_NO_ROOM_FOR_REQUEST,
        Self::CPB_PROTOCOLS_LOG_PACKET_NOT_FULL,
        Self::CPB_PROTOCOLS_LOG_MALFORMED_BODY,
        Self::CPB_PROTOCOLS_LOG_DESCRIPTION_TOO_LONG,
        Self::CPB_PROTOCOLS_LOG_RESPONSE_TOO_LONG,
        Self::CPB_PROTOCOLS_LOG_RESPONSE_NOT_KEPT,
        Self::CPB_PROTOCOLS_LOG_OLD_REQUEST,
        Self::CPB_PROTOCOLS_LOG_ANSWERED_WITH_ERROR,
        Self::CPB_PROTOCOLS_LOG_NO_SUCH_EXCHANGE,
        Self::CPB_PROTOCOLS_LOG_RESPONSE_NOT_UNDERSTOOD,
        Self::CPB_PROTOCOLS_LOG_NOTIFICATION_NOT_TAKEN,
        Self::CPB_PROTOCOLS_LOG_NOTIFICATION_TOO_LONG,
        Self::CPB_PROTOCOLS_LOG_NOTIFICATION_TAKEN_BEFORE,
        Self::CPB_PROTOCOLS_LOG_MESSAGE_GIVEN_UP,
        Self::CPB_PROTOCOLS_LOG_NO_ROOM_FOR_MESSAGE,
        Self::CPB_PROTOCOLS_LOG_NOT_SENT,
        Self::CPB_PROTOCOLS_LOG_TRANSFER_NOT_FORGOTTEN,
        Self::CPB_PROTOCOLS_LOG_OPERATION_NOT_SUPPORTED,
        Self::CPB_PROTOCOLS_LOG_MALFORMED_APPLICATION_DATA,
        Self::CPB_PROTOCOLS_LOG_NOT_HOST,
        Self::CPB_PROTOCOLS_LOG_MEMBERSHIP_NOT_ALLOWED,
        Self::CPB_PROTOCOLS_LOG_CODE_UNDECIDED,
        Self::CPB_PROTOCOLS_LOG_CODE_OPEN_ALREADY,
        Self::CPB_PROTOCOLS_LOG_NO_ROOM_FOR_CODE,
        Self::CPB_PROTOCOLS_LOG_CODE_NOT_OPENED,
        Self::CPB_PROTOCOLS_LOG_RECORD_NOT_STORED,
        Self::CPB_PROTOCOLS_LOG_SUSPENSION_NOT_CHANGED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_PROTOCOLS_LOG_UNREADABLE_MESSAGE"),
            2 => Some("CPB_PROTOCOLS_LOG_UNREADABLE_REQUEST"),
            3 => Some("CPB_PROTOCOLS_LOG_PROTOCOL_NOT_TAKEN"),
            4 => Some("CPB_PROTOCOLS_LOG_CANNOT_ANSWER"),
            5 => Some("CPB_PROTOCOLS_LOG_ALREADY_EXECUTING"),
            6 => Some("CPB_PROTOCOLS_LOG_RESPONSE_STILL_SENDING"),
            7 => Some("CPB_PROTOCOLS_LOG_NO_ROOM_FOR_SOURCE"),
            8 => Some("CPB_PROTOCOLS_LOG_SESSION_BEGAN_BEFORE"),
            9 => Some("CPB_PROTOCOLS_LOG_NO_ROOM_FOR_ANSWER"),
            10 => Some("CPB_PROTOCOLS_LOG_MODE_NOT_TOLD"),
            11 => Some("CPB_PROTOCOLS_LOG_REQUEST_TOO_LONG"),
            12 => Some("CPB_PROTOCOLS_LOG_NO_ROOM_FOR_REQUEST"),
            13 => Some("CPB_PROTOCOLS_LOG_PACKET_NOT_FULL"),
            14 => Some("CPB_PROTOCOLS_LOG_MALFORMED_BODY"),
            15 => Some("CPB_PROTOCOLS_LOG_DESCRIPTION_TOO_LONG"),
            16 => Some("CPB_PROTOCOLS_LOG_RESPONSE_TOO_LONG"),
            17 => Some("CPB_PROTOCOLS_LOG_RESPONSE_NOT_KEPT"),
            18 => Some("CPB_PROTOCOLS_LOG_OLD_REQUEST"),
            19 => Some("CPB_PROTOCOLS_LOG_ANSWERED_WITH_ERROR"),
            20 => Some("CPB_PROTOCOLS_LOG_NO_SUCH_EXCHANGE"),
            21 => Some("CPB_PROTOCOLS_LOG_RESPONSE_NOT_UNDERSTOOD"),
            22 => Some("CPB_PROTOCOLS_LOG_NOTIFICATION_NOT_TAKEN"),
            23 => Some("CPB_PROTOCOLS_LOG_NOTIFICATION_TOO_LONG"),
            24 => Some("CPB_PROTOCOLS_LOG_NOTIFICATION_TAKEN_BEFORE"),
            25 => Some("CPB_PROTOCOLS_LOG_MESSAGE_GIVEN_UP"),
            26 => Some("CPB_PROTOCOLS_LOG_NO_ROOM_FOR_MESSAGE"),
            27 => Some("CPB_PROTOCOLS_LOG_NOT_SENT"),
            28 => Some("CPB_PROTOCOLS_LOG_TRANSFER_NOT_FORGOTTEN"),
            29 => Some("CPB_PROTOCOLS_LOG_OPERATION_NOT_SUPPORTED"),
            30 => Some("CPB_PROTOCOLS_LOG_MALFORMED_APPLICATION_DATA"),
            31 => Some("CPB_PROTOCOLS_LOG_NOT_HOST"),
            32 => Some("CPB_PROTOCOLS_LOG_MEMBERSHIP_NOT_ALLOWED"),
            33 => Some("CPB_PROTOCOLS_LOG_CODE_UNDECIDED"),
            34 => Some("CPB_PROTOCOLS_LOG_CODE_OPEN_ALREADY"),
            35 => Some("CPB_PROTOCOLS_LOG_NO_ROOM_FOR_CODE"),
            36 => Some("CPB_PROTOCOLS_LOG_CODE_NOT_OPENED"),
            37 => Some("CPB_PROTOCOLS_LOG_RECORD_NOT_STORED"),
            38 => Some("CPB_PROTOCOLS_LOG_SUSPENSION_NOT_CHANGED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_protocols_log_cause {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_protocols_log_cause({})", self.0),
        }
    }
}

/// `cpb_object_transfer_error` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_object_transfer_error(pub u32);

impl cpb_object_transfer_error {
    pub const CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE: Self = Self(32769);
    pub const CPB_OBJECT_TRANSFER_ERROR_RANGE_NOT_SATISFIABLE: Self = Self(32770);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] =
        [Self::CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE, Self::CPB_OBJECT_TRANSFER_ERROR_RANGE_NOT_SATISFIABLE];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            32769 => Some("CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE"),
            32770 => Some("CPB_OBJECT_TRANSFER_ERROR_RANGE_NOT_SATISFIABLE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_object_transfer_error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_object_transfer_error({})", self.0),
        }
    }
}

/// `cpb_object_operation` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_object_operation(pub u32);

impl cpb_object_operation {
    pub const CPB_OBJECT_OPERATION_OFFER: Self = Self(1);
    pub const CPB_OBJECT_OPERATION_READ: Self = Self(2);
    pub const CPB_OBJECT_OPERATION_RESULT: Self = Self(3);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_OBJECT_OPERATION_OFFER, Self::CPB_OBJECT_OPERATION_READ, Self::CPB_OBJECT_OPERATION_RESULT];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_OBJECT_OPERATION_OFFER"),
            2 => Some("CPB_OBJECT_OPERATION_READ"),
            3 => Some("CPB_OBJECT_OPERATION_RESULT"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_object_operation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_object_operation({})", self.0),
        }
    }
}

/// `cpb_object_offer_answer` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_object_offer_answer(pub u32);

impl cpb_object_offer_answer {
    pub const CPB_OBJECT_OFFER_NOTED: Self = Self(1);
    pub const CPB_OBJECT_OFFER_STORED_ALREADY: Self = Self(2);
    pub const CPB_OBJECT_OFFER_DECLINED: Self = Self(3);
    pub const CPB_OBJECT_OFFER_TOO_LONG: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 4] = [
        Self::CPB_OBJECT_OFFER_NOTED,
        Self::CPB_OBJECT_OFFER_STORED_ALREADY,
        Self::CPB_OBJECT_OFFER_DECLINED,
        Self::CPB_OBJECT_OFFER_TOO_LONG,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_OBJECT_OFFER_NOTED"),
            2 => Some("CPB_OBJECT_OFFER_STORED_ALREADY"),
            3 => Some("CPB_OBJECT_OFFER_DECLINED"),
            4 => Some("CPB_OBJECT_OFFER_TOO_LONG"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_object_offer_answer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_object_offer_answer({})", self.0),
        }
    }
}

/// `cpb_object_result` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_object_result(pub u32);

impl cpb_object_result {
    pub const CPB_OBJECT_RESULT_STORED: Self = Self(1);
    pub const CPB_OBJECT_RESULT_MISMATCH: Self = Self(2);
    pub const CPB_OBJECT_RESULT_ABANDONED: Self = Self(3);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_OBJECT_RESULT_STORED, Self::CPB_OBJECT_RESULT_MISMATCH, Self::CPB_OBJECT_RESULT_ABANDONED];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_OBJECT_RESULT_STORED"),
            2 => Some("CPB_OBJECT_RESULT_MISMATCH"),
            3 => Some("CPB_OBJECT_RESULT_ABANDONED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_object_result {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_object_result({})", self.0),
        }
    }
}

/// `cpb_object_reading_step_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_object_reading_step_kind(pub u32);

impl cpb_object_reading_step_kind {
    pub const CPB_OBJECT_READING_OTHER_EXCHANGE: Self = Self(1);
    pub const CPB_OBJECT_READING_PART: Self = Self(2);
    pub const CPB_OBJECT_READING_WHOLE: Self = Self(3);
    pub const CPB_OBJECT_READING_MISMATCH: Self = Self(4);
    pub const CPB_OBJECT_READING_TOO_LONG: Self = Self(5);
    pub const CPB_OBJECT_READING_REFUSED: Self = Self(6);
    pub const CPB_OBJECT_READING_NOT_UNDERSTOOD: Self = Self(7);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 7] = [
        Self::CPB_OBJECT_READING_OTHER_EXCHANGE,
        Self::CPB_OBJECT_READING_PART,
        Self::CPB_OBJECT_READING_WHOLE,
        Self::CPB_OBJECT_READING_MISMATCH,
        Self::CPB_OBJECT_READING_TOO_LONG,
        Self::CPB_OBJECT_READING_REFUSED,
        Self::CPB_OBJECT_READING_NOT_UNDERSTOOD,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_OBJECT_READING_OTHER_EXCHANGE"),
            2 => Some("CPB_OBJECT_READING_PART"),
            3 => Some("CPB_OBJECT_READING_WHOLE"),
            4 => Some("CPB_OBJECT_READING_MISMATCH"),
            5 => Some("CPB_OBJECT_READING_TOO_LONG"),
            6 => Some("CPB_OBJECT_READING_REFUSED"),
            7 => Some("CPB_OBJECT_READING_NOT_UNDERSTOOD"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_object_reading_step_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_object_reading_step_kind({})", self.0),
        }
    }
}

/// `cpb_application_data_state` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_application_data_state(pub u32);

impl cpb_application_data_state {
    pub const CPB_APPLICATION_DATA_NONE: Self = Self(1);
    pub const CPB_APPLICATION_DATA_NOT_RECEIVED: Self = Self(2);
    pub const CPB_APPLICATION_DATA_RECEIVED: Self = Self(3);
    pub const CPB_APPLICATION_DATA_MALFORMED: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 4] = [
        Self::CPB_APPLICATION_DATA_NONE,
        Self::CPB_APPLICATION_DATA_NOT_RECEIVED,
        Self::CPB_APPLICATION_DATA_RECEIVED,
        Self::CPB_APPLICATION_DATA_MALFORMED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_APPLICATION_DATA_NONE"),
            2 => Some("CPB_APPLICATION_DATA_NOT_RECEIVED"),
            3 => Some("CPB_APPLICATION_DATA_RECEIVED"),
            4 => Some("CPB_APPLICATION_DATA_MALFORMED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_application_data_state {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_application_data_state({})", self.0),
        }
    }
}

/// `cpb_code_state` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_code_state(pub u32);

impl cpb_code_state {
    pub const CPB_CODE_STATE_OPEN: Self = Self(1);
    pub const CPB_CODE_STATE_AWAITING_DECISION: Self = Self(2);
    pub const CPB_CODE_STATE_ADMITTED: Self = Self(3);
    pub const CPB_CODE_STATE_REFUSED: Self = Self(4);
    pub const CPB_CODE_STATE_EXPIRED: Self = Self(5);
    pub const CPB_CODE_STATE_CHECKS_FAILED: Self = Self(6);
    pub const CPB_CODE_STATE_REVOKED: Self = Self(7);
    pub const CPB_CODE_STATE_UNKNOWN: Self = Self(8);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 8] = [
        Self::CPB_CODE_STATE_OPEN,
        Self::CPB_CODE_STATE_AWAITING_DECISION,
        Self::CPB_CODE_STATE_ADMITTED,
        Self::CPB_CODE_STATE_REFUSED,
        Self::CPB_CODE_STATE_EXPIRED,
        Self::CPB_CODE_STATE_CHECKS_FAILED,
        Self::CPB_CODE_STATE_REVOKED,
        Self::CPB_CODE_STATE_UNKNOWN,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_CODE_STATE_OPEN"),
            2 => Some("CPB_CODE_STATE_AWAITING_DECISION"),
            3 => Some("CPB_CODE_STATE_ADMITTED"),
            4 => Some("CPB_CODE_STATE_REFUSED"),
            5 => Some("CPB_CODE_STATE_EXPIRED"),
            6 => Some("CPB_CODE_STATE_CHECKS_FAILED"),
            7 => Some("CPB_CODE_STATE_REVOKED"),
            8 => Some("CPB_CODE_STATE_UNKNOWN"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_code_state {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_code_state({})", self.0),
        }
    }
}

/// `cpb_code_means` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_code_means(pub u32);

impl cpb_code_means {
    pub const CPB_CODE_MEANS_CONVEYED: Self = Self(1);
    pub const CPB_CODE_MEANS_OBTAINED: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_CODE_MEANS_CONVEYED, Self::CPB_CODE_MEANS_OBTAINED];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_CODE_MEANS_CONVEYED"),
            2 => Some("CPB_CODE_MEANS_OBTAINED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_code_means {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_code_means({})", self.0),
        }
    }
}

/// `cpb_membership_notice_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_membership_notice_kind(pub u32);

impl cpb_membership_notice_kind {
    pub const CPB_MEMBERSHIP_NOTICE_LEAVING: Self = Self(1);
    pub const CPB_MEMBERSHIP_NOTICE_STILL_HERE: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_MEMBERSHIP_NOTICE_LEAVING, Self::CPB_MEMBERSHIP_NOTICE_STILL_HERE];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_MEMBERSHIP_NOTICE_LEAVING"),
            2 => Some("CPB_MEMBERSHIP_NOTICE_STILL_HERE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_membership_notice_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_membership_notice_kind({})", self.0),
        }
    }
}

// ------------------------------------------------------------------ objects

/// `cpb_protocols` of the header: an object the application never looks into.
#[repr(C)]
#[derive(Debug)]
pub struct cpb_protocols {
    _private: [u8; 0],
}

/// `cpb_object_hasher` of the header: an object the application never looks into.
#[repr(C)]
#[derive(Debug)]
pub struct cpb_object_hasher {
    _private: [u8; 0],
}

/// `cpb_object_reading` of the header: an object the application never looks into.
#[repr(C)]
#[derive(Debug)]
pub struct cpb_object_reading {
    _private: [u8; 0],
}

/// `cpb_membership_host` of the header: an object the application never looks into.
#[repr(C)]
#[derive(Debug)]
pub struct cpb_membership_host {
    _private: [u8; 0],
}

/// `cpb_mode_of_request` of the header: a function of the application, or None for NULL.
pub type cpb_mode_of_request = Option<
    unsafe extern "C" fn(context: *mut core::ffi::c_void, first_part: *const u8, length: usize) -> cpb_request_mode,
>;

// --------------------------------------------------------------- structures

/// `cpb_exchange_id` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_exchange_id {
    pub boot_count: u32,
    pub exchange_number: u32,
}

impl Default for cpb_exchange_id {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_transfer_name` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_transfer_name {
    pub boot_count: u32,
    pub group_state_number: u32,
    pub transfer_number: u32,
}

impl Default for cpb_transfer_name {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_limits` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocols_limits {
    pub max_exchanges: u32,
    pub longest_request_sent: u32,
    pub max_outgoing_messages: u32,
    pub longest_message_sent: u32,
    pub max_incoming_messages: u32,
    pub longest_message_taken: u32,
    pub max_messages_per_sender: u32,
    pub max_request_records: u32,
    pub max_request_sources: u32,
    pub max_remembered_transfers: u32,
    pub max_protocols: u32,
    pub max_exceptions: u32,
    pub max_log_records: u32,
}

impl Default for cpb_protocols_limits {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_config` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocols_config {
    pub struct_size: u32,
    pub limits: cpb_protocols_limits,
    pub max_open_transfers: u32,
    pub receive_window: u32,
}

impl Default for cpb_protocols_config {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocol_definition` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocol_definition {
    pub struct_size: u32,
    pub number: u16,
    pub form: cpb_protocol_form,
    pub private_name: *const core::ffi::c_char,
    pub longest_request: u32,
    pub longest_response: u32,
    pub mode: cpb_request_mode,
    pub mode_of_request: cpb_mode_of_request,
    pub mode_context: *mut core::ffi::c_void,
    pub notifications: cpb_notifications_taken,
    pub longest_notification: u32,
    pub longest_transfer: u32,
}

impl Default for cpb_protocol_definition {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_exchange_cause` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_exchange_cause {
    pub kind: cpb_exchange_cause_kind,
    pub end_reason: cpb_transfer_end_reason,
    pub core_status: cpb_status,
}

impl Default for cpb_exchange_cause {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_unknown_outcome` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_unknown_outcome {
    pub struct_size: u32,
    pub copies: u32,
    pub cause: cpb_exchange_cause,
}

impl Default for cpb_unknown_outcome {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_device_description` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_device_description {
    pub manufacturer: cpb_bytes,
    pub model: cpb_bytes,
    pub software_version: cpb_bytes,
    pub entries: cpb_bytes,
    pub entry_count: u32,
    pub appearance: u16,
    pub os_name: cpb_bytes,
    pub os_version: cpb_bytes,
}

impl Default for cpb_device_description {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocol_entry` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocol_entry {
    pub struct_size: u32,
    pub number: u16,
    pub max_transfer_length: u32,
    pub private_name: cpb_bytes,
}

impl Default for cpb_protocol_entry {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_exchange_ended` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocols_exchange_ended {
    pub outcome: cpb_exchange_outcome,
    pub cause: cpb_exchange_cause,
    pub response: cpb_bytes,
    pub round_trip_time_known: bool,
    pub round_trip_time: u64,
    pub description: cpb_device_description,
    pub receipt: cpb_transfer_receipt,
    pub error_code: u16,
    pub execution: cpb_request_execution,
    pub diagnostic: cpb_bytes,
}

impl Default for cpb_protocols_exchange_ended {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_request` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocols_request {
    pub request: u64,
    pub mode: cpb_request_mode,
    pub max_response_length: u32,
    pub body: cpb_bytes,
}

impl Default for cpb_protocols_request {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_notification` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocols_notification {
    pub body: cpb_bytes,
}

impl Default for cpb_protocols_notification {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_event` of the header.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cpb_protocols_event {
    pub struct_size: u32,
    pub kind: cpb_protocols_event_kind,
    pub device: cpb_key_reference,
    pub protocol: u16,
    pub exchange: cpb_exchange_id,
    pub detail: cpb_protocols_event_detail,
}

impl Default for cpb_protocols_event {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_log_record` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_protocols_log_record {
    pub struct_size: u32,
    pub cause: cpb_protocols_log_cause,
    pub device: cpb_key_reference,
    pub protocol: u16,
    pub exchange_known: bool,
    pub exchange: cpb_exchange_id,
    pub error_code: u16,
    pub core_status: cpb_status,
    pub time: u64,
    pub dropped_before: u32,
}

impl Default for cpb_protocols_log_record {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_object_hash` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_object_hash {
    pub length: u8,
    pub bytes: [u8; CPB_MAX_HASH_LENGTH as usize],
}

impl Default for cpb_object_hash {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_object_offer` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_object_offer {
    pub struct_size: u32,
    pub object: cpb_object_hash,
    pub object_length: u64,
    pub name: *const core::ffi::c_char,
    pub media_type: *const core::ffi::c_char,
}

impl Default for cpb_object_offer {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_object_request` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_object_request {
    pub struct_size: u32,
    pub operation: cpb_object_operation,
    pub object: cpb_object_hash,
    pub object_length: u64,
    pub name: cpb_bytes,
    pub media_type: cpb_bytes,
    pub offset: u64,
    pub longest_data: usize,
    pub result: cpb_object_result,
}

impl Default for cpb_object_request {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_object_reading_state` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_object_reading_state {
    pub struct_size: u32,
    pub object: cpb_object_hash,
    pub object_length_known: bool,
    pub object_length: u64,
    pub offset: u64,
}

impl Default for cpb_object_reading_state {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_object_reading_step` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_object_reading_step {
    pub struct_size: u32,
    pub kind: cpb_object_reading_step_kind,
    pub offset: u64,
    pub data: cpb_bytes,
    pub object_length: u64,
    pub error_code: u16,
}

impl Default for cpb_object_reading_step {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_application_data` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_application_data {
    pub struct_size: u32,
    pub salt: [u8; CPB_APPLICATION_DATA_SALT_LENGTH as usize],
    pub entries: cpb_bytes,
    pub entry_count: u32,
}

impl Default for cpb_application_data {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_application_data_entry` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_application_data_entry {
    pub struct_size: u32,
    pub name: cpb_bytes,
    pub value: cpb_bytes,
}

impl Default for cpb_application_data_entry {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_membership_host_config` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_membership_host_config {
    pub struct_size: u32,
    pub max_members: u32,
    pub max_admission_requests: u32,
    pub code_seconds: u32,
    pub suspend_leaving_members: bool,
}

impl Default for cpb_membership_host_config {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_code_origin` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_code_origin {
    pub struct_size: u32,
    pub member: cpb_key_reference,
    pub means: cpb_code_means,
}

impl Default for cpb_code_origin {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_membership_notice` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_membership_notice {
    pub struct_size: u32,
    pub kind: cpb_membership_notice_kind,
    pub member: cpb_key_reference,
}

impl Default for cpb_membership_notice {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_protocols_event_detail` of the header.
#[repr(C)]
#[derive(Clone, Copy)]
pub union cpb_protocols_event_detail {
    pub exchange_ended: cpb_protocols_exchange_ended,
    pub request: cpb_protocols_request,
    pub notification: cpb_protocols_notification,
    pub description: cpb_device_description,
}

impl Default for cpb_protocols_event_detail {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

// ---------------------------------------------------------------- functions

unsafe extern "C" {
    pub fn cpb_protocols_api_version() -> u32;
    pub fn cpb_protocols_status_text(status: cpb_protocols_status) -> *const core::ffi::c_char;
    pub fn cpb_protocols_status_may_pass(status: cpb_protocols_status) -> bool;
    pub fn cpb_exchange_error_name(error_code: u16) -> *const core::ffi::c_char;
    pub fn cpb_protocols_memory_size(config: *const cpb_protocols_config, size: *mut usize) -> cpb_protocols_status;
    pub fn cpb_protocols_init(
        protocols: *mut *mut cpb_protocols,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        config: *const cpb_protocols_config,
        core: *mut cpb_core,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_wipe(protocols: *mut cpb_protocols) -> cpb_protocols_status;
    pub fn cpb_protocols_last_core_status(
        protocols: *const cpb_protocols,
        core_status: *mut cpb_status,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_define_protocol(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        definition: *const cpb_protocol_definition,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_set_taken_from(
        protocols: *mut cpb_protocols,
        protocol: u16,
        device: *const cpb_key_reference,
        taken: bool,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_set_diagnostics_mode(
        protocols: *mut cpb_protocols,
        mode: cpb_diagnostics_mode,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_forget_device(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        device: *const cpb_key_reference,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_handle_event(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        event: *const cpb_event,
        taken: *mut bool,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_advance(protocols: *mut cpb_protocols, core: *mut cpb_core, now: u64) -> cpb_protocols_status;
    pub fn cpb_protocols_poll_event(
        protocols: *mut cpb_protocols,
        event: *mut cpb_protocols_event,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_poll_log(
        protocols: *mut cpb_protocols,
        record: *mut cpb_protocols_log_record,
    ) -> cpb_protocols_status;
    pub fn cpb_describe_protocols_log_record(
        record: *const cpb_protocols_log_record,
        text: *mut core::ffi::c_char,
        capacity: usize,
        length: *mut usize,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_request(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        responder: *const cpb_key_reference,
        protocol: u16,
        max_response_length: u32,
        body: *const u8,
        length: usize,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_repeat_request(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        exchange: *const cpb_exchange_id,
        copies: *mut u32,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_stop_waiting(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        exchange: *const cpb_exchange_id,
        unknown: *mut cpb_unknown_outcome,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_get_request_message(
        protocols: *const cpb_protocols,
        exchange: *const cpb_exchange_id,
        message: *mut cpb_bytes,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_resume_request(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        responder: *const cpb_key_reference,
        protocol: u16,
        message: *const u8,
        length: usize,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_get_longest_request_body(
        protocols: *const cpb_protocols,
        length: *mut usize,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_get_request_body(
        protocols: *const cpb_protocols,
        request: u64,
        body: *mut cpb_bytes,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_response(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        request: u64,
        body: *const u8,
        length: usize,
        taken: *mut bool,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_error(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        request: u64,
        error_code: u16,
        cause: *const core::ffi::c_char,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_notification(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        protocol: u16,
        body: *const u8,
        length: usize,
        notification: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_repeat_notification(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        notification: *const cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_define_echo(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        answers: bool,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_echo(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        responder: *const cpb_key_reference,
        data: *const u8,
        length: usize,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_define_device_description(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        answers: bool,
        longest_response: u32,
        notifications: cpb_notifications_taken,
        longest_notification: u32,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_set_description_texts(
        protocols: *mut cpb_protocols,
        manufacturer: *const core::ffi::c_char,
        model: *const core::ffi::c_char,
        software_version: *const core::ffi::c_char,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_set_device_kind(
        protocols: *mut cpb_protocols,
        appearance: u16,
        os_name: *const core::ffi::c_char,
        os_version: *const core::ffi::c_char,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_request_description(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        responder: *const cpb_key_reference,
        max_response_length: u32,
        asked: *const u16,
        asked_count: usize,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_description(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        notification: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_get_protocol_entry(
        description: *const cpb_device_description,
        position: u32,
        entry: *mut cpb_protocol_entry,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_define_transfer_receipt(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        answers: bool,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_open_transfer(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        max_transfer_length: u32,
        protocol: u16,
        transfer: *mut cpb_transfer_name,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_get_notification_transfer(
        protocols: *const cpb_protocols,
        notification: *const cpb_exchange_id,
        transfer: *mut cpb_transfer_name,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_request_receipt(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        receiver: *const cpb_key_reference,
        transfer: *const cpb_transfer_name,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_discard_transfer(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        sender: *const cpb_key_reference,
        transfer_number: u32,
    ) -> cpb_protocols_status;
    pub fn cpb_object_hasher_size() -> usize;
    pub fn cpb_object_hasher_init(
        hasher: *mut *mut cpb_object_hasher,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        cipher_suite: cpb_cipher_suite,
    ) -> cpb_protocols_status;
    pub fn cpb_object_hasher_update(
        hasher: *mut cpb_object_hasher,
        content: *const u8,
        length: usize,
    ) -> cpb_protocols_status;
    pub fn cpb_object_hasher_finish(
        hasher: *mut cpb_object_hasher,
        object: *mut cpb_object_hash,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_define_object_transfer(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        answers: bool,
        longest_response: u32,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_object_offer(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        recipient: *const cpb_key_reference,
        offer: *const cpb_object_offer,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_read_object_offer_answer(
        body: *const u8,
        length: usize,
        answer: *mut cpb_object_offer_answer,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_read_object_request(
        protocols: *const cpb_protocols,
        request: u64,
        object_request: *mut cpb_object_request,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_answer_object_offer(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        request: u64,
        answer: cpb_object_offer_answer,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_object_range(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        request: u64,
        object_length: u64,
        data: *const u8,
        length: usize,
        sent: *mut usize,
        taken: *mut bool,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_take_object_result(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        request: u64,
        object: *mut cpb_object_hash,
        result: *mut cpb_object_result,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_object_result(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        source: *const cpb_key_reference,
        object: *const cpb_object_hash,
        result: cpb_object_result,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_object_range_length(data_packets: u32) -> u32;
    pub fn cpb_object_reading_size() -> usize;
    pub fn cpb_object_reading_init(
        reading: *mut *mut cpb_object_reading,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        object: *const cpb_object_hash,
        greatest_length: u64,
        object_length: *const u64,
    ) -> cpb_protocols_status;
    pub fn cpb_object_reading_init_application_data(
        reading: *mut *mut cpb_object_reading,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
    ) -> cpb_protocols_status;
    pub fn cpb_object_reading_get_state(
        reading: *const cpb_object_reading,
        state: *mut cpb_object_reading_state,
    ) -> cpb_protocols_status;
    pub fn cpb_object_reading_take_stored(
        reading: *mut cpb_object_reading,
        data: *const u8,
        length: usize,
        step: *mut cpb_object_reading_step,
    ) -> cpb_protocols_status;
    pub fn cpb_object_reading_ask(
        reading: *mut cpb_object_reading,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        source: *const cpb_key_reference,
        length: u32,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_object_reading_take(
        reading: *mut cpb_object_reading,
        event: *const cpb_protocols_event,
        step: *mut cpb_object_reading_step,
    ) -> cpb_protocols_status;
    pub fn cpb_object_reading_wipe(reading: *mut cpb_object_reading) -> cpb_protocols_status;
    pub fn cpb_read_application_data(
        bytes: *const u8,
        length: usize,
        data: *mut cpb_application_data,
    ) -> cpb_protocols_status;
    pub fn cpb_get_application_data_entry(
        data: *const cpb_application_data,
        position: u32,
        entry: *mut cpb_application_data_entry,
    ) -> cpb_protocols_status;
    pub fn cpb_find_application_data_entry(
        data: *const cpb_application_data,
        name: *const core::ffi::c_char,
        entry: *mut cpb_application_data_entry,
    ) -> cpb_protocols_status;
    pub fn cpb_change_application_data(
        earlier: *const u8,
        earlier_length: usize,
        name: *const core::ffi::c_char,
        value: *const cpb_bytes,
        salt: *const u8,
        buffer: *mut u8,
        capacity: usize,
        length: *mut usize,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_get_application_data_state(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        held: *const u8,
        length: usize,
        state: *mut cpb_application_data_state,
        data: *mut cpb_application_data,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_define_membership_request(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        longest_response: u32,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_device_code(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        host: *const cpb_key_reference,
        device_code: *const u8,
        length: usize,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_send_short_code(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        host: *const cpb_key_reference,
        digits: *const core::ffi::c_char,
        length: usize,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_request_code(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        host: *const cpb_key_reference,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_protocols_request_code_state(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        host: *const cpb_key_reference,
        code_exchange: *const cpb_exchange_id,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_read_code_state(body: *const u8, length: usize, state: *mut cpb_code_state) -> cpb_protocols_status;
    pub fn cpb_protocols_send_leave(
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        host: *const cpb_key_reference,
        exchange: *mut cpb_exchange_id,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_size(max_members: u32) -> usize;
    pub fn cpb_membership_host_init(
        host: *mut *mut cpb_membership_host,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        config: *const cpb_membership_host_config,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_load_record(
        host: *mut cpb_membership_host,
        member: *const cpb_key_reference,
        record: *const u8,
        length: usize,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_allow(
        host: *mut cpb_membership_host,
        member: *const cpb_key_reference,
        may_convey: bool,
        may_obtain: bool,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_handle_event(
        host: *mut cpb_membership_host,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        event: *const cpb_event,
        taken: *mut bool,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_take_request(
        host: *mut cpb_membership_host,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        request: u64,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_poll_record(
        host: *mut cpb_membership_host,
        member: *mut cpb_key_reference,
        record: *mut u8,
        capacity: usize,
        length: *mut usize,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_record_stored(
        host: *mut cpb_membership_host,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        member: *const cpb_key_reference,
        stored: bool,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_get_origin(
        host: *const cpb_membership_host,
        code_number: *const u8,
        length: usize,
        origin: *mut cpb_code_origin,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_poll_notice(
        host: *mut cpb_membership_host,
        notice: *mut cpb_membership_notice,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_keep_member(
        host: *mut cpb_membership_host,
        protocols: *mut cpb_protocols,
        core: *mut cpb_core,
        now: u64,
        member: *const cpb_key_reference,
    ) -> cpb_protocols_status;
    pub fn cpb_membership_host_wipe(host: *mut cpb_membership_host) -> cpb_protocols_status;
}
