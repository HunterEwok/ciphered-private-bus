// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

// Written by tools/make_ffi.py from docs/spec/api.toml; do not edit by hand.

#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    missing_docs,
    missing_debug_implementations,
    clippy::all,
    clippy::pedantic
)]

// ---------------------------------------------------------------- constants

pub const CPB_API_VERSION_MAJOR: u32 = 0;
pub const CPB_API_VERSION_MINOR: u32 = 1;
pub const CPB_API_VERSION_PATCH: u32 = 0;
pub const CPB_API_VERSION_MAJOR_SHIFT: u32 = 16;
pub const CPB_API_VERSION_MINOR_SHIFT: u32 = 8;
pub const CPB_SPECIFICATION_MAJOR_VERSION: u32 = 1;
pub const CPB_SPECIFICATION_MINOR_VERSION: u32 = 0;
pub const CPB_SALT_LENGTH: u32 = 32;
pub const CPB_CODE_SECRET_LENGTH: u32 = 32;
pub const CPB_KEY_POINTER_LENGTH: u32 = 8;
pub const CPB_MAX_MEMBERS: u32 = 65535;
pub const CPB_MAX_EPOCH: u32 = 65535;
pub const CPB_CLOSURE_STATE_NUMBER: u32 = 4294967295;
pub const CPB_MAX_LINE_LIST_ENTRIES: u32 = 4096;
pub const CPB_MAX_PATH_HASHES: u32 = 16;
pub const CPB_MAX_DISPLAY_NAME_LENGTH: u32 = 255;
pub const CPB_MAX_PAYLOAD_LENGTH: u32 = 1024;
pub const CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES: u32 = 255;
pub const CPB_MAX_LINE_RUNS: u32 = 2047;
pub const CPB_MIN_SESSION_LIFETIME: u32 = 1;
pub const CPB_MIN_PBKDF_ITERATIONS: u32 = 1000;
pub const CPB_MAX_PBKDF_ITERATIONS: u32 = 100000;
pub const CPB_MAX_SHORT_CODE_FAILURES: u32 = 20;
pub const CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW: u32 = 5;
pub const CPB_MAX_SHORT_CODE_WINDOW_SECONDS: u32 = 900;
pub const CPB_MAX_SHORT_CODE_DIGITS: u32 = 11;
pub const CPB_MAX_HASH_LENGTH: u32 = 64;
pub const CPB_MAX_TRANSPORT_ADDRESS_LENGTH: u32 = 64;
pub const CPB_MIN_ENTROPY_LENGTH: u32 = 48;
pub const CPB_MEMORY_ALIGNMENT: u32 = 16;
pub const CPB_MILLISECONDS_PER_SECOND: u32 = 1000;
pub const CPB_ENUM_MAX_VALUE: u32 = 2147483647;
pub const CPB_API_VERSION: u32 = (CPB_API_VERSION_MAJOR << CPB_API_VERSION_MAJOR_SHIFT)
    | (CPB_API_VERSION_MINOR << CPB_API_VERSION_MINOR_SHIFT)
    | CPB_API_VERSION_PATCH;

// ------------------------------------------------------------- enumerations

/// `cpb_status` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_status(pub u32);

impl cpb_status {
    pub const CPB_STATUS_OK: Self = Self(0);
    pub const CPB_STATUS_EMPTY: Self = Self(1);
    pub const CPB_STATUS_DISCARDED: Self = Self(2);
    pub const CPB_STATUS_INVALID_ARGUMENT: Self = Self(3);
    pub const CPB_STATUS_BUFFER_TOO_SMALL: Self = Self(4);
    pub const CPB_STATUS_MEMORY_TOO_SMALL: Self = Self(5);
    pub const CPB_STATUS_MISALIGNED_MEMORY: Self = Self(6);
    pub const CPB_STATUS_UNSUPPORTED_CIPHER_SUITE: Self = Self(7);
    pub const CPB_STATUS_NEEDS_ENTROPY: Self = Self(8);
    pub const CPB_STATUS_WRONG_STATE: Self = Self(9);
    pub const CPB_STATUS_NOT_PERMITTED: Self = Self(10);
    pub const CPB_STATUS_SUSPENDED: Self = Self(11);
    pub const CPB_STATUS_NOT_READY: Self = Self(12);
    pub const CPB_STATUS_NO_PEER_SESSION: Self = Self(13);
    pub const CPB_STATUS_TRANSFER_LIMIT: Self = Self(14);
    pub const CPB_STATUS_UNKNOWN_TRANSFER: Self = Self(15);
    pub const CPB_STATUS_NUMBER_EXHAUSTED: Self = Self(16);
    pub const CPB_STATUS_CAPACITY: Self = Self(17);
    pub const CPB_STATUS_STOPPED: Self = Self(18);
    pub const CPB_STATUS_NOT_HOST: Self = Self(19);
    pub const CPB_STATUS_STORAGE_FAILED: Self = Self(20);
    pub const CPB_STATUS_INVALID_RECORD: Self = Self(21);
    pub const CPB_STATUS_INTERNAL: Self = Self(22);
    pub const CPB_STATUS_NOT_BUILT: Self = Self(23);
    pub const CPB_STATUS_SIGNATURE_CANCELLED: Self = Self(24);
    pub const CPB_STATUS_HOST_MAY_LACK_MEMORY: Self = Self(26);
    pub const CPB_STATUS_NOT_IN_SUITE: Self = Self(27);
    pub const CPB_STATUS_RECORD_TOO_NEW: Self = Self(28);
    pub const CPB_STATUS_PEER_KEY_REVOKED: Self = Self(29);
    pub const CPB_STATUS_PEER_KEY_COPIED: Self = Self(30);
    pub const CPB_STATUS_SHORT_CODE_WINDOW_CLOSED: Self = Self(31);
    pub const CPB_STATUS_KEY_NOT_ERASED: Self = Self(32);
    pub const CPB_STATUS_GROUP_CLOSED: Self = Self(33);
    pub const CPB_STATUS_SEED_NOT_STORED: Self = Self(34);
    pub const CPB_STATUS_BLOCKED: Self = Self(25);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 35] = [
        Self::CPB_STATUS_OK,
        Self::CPB_STATUS_EMPTY,
        Self::CPB_STATUS_DISCARDED,
        Self::CPB_STATUS_INVALID_ARGUMENT,
        Self::CPB_STATUS_BUFFER_TOO_SMALL,
        Self::CPB_STATUS_MEMORY_TOO_SMALL,
        Self::CPB_STATUS_MISALIGNED_MEMORY,
        Self::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE,
        Self::CPB_STATUS_NEEDS_ENTROPY,
        Self::CPB_STATUS_WRONG_STATE,
        Self::CPB_STATUS_NOT_PERMITTED,
        Self::CPB_STATUS_SUSPENDED,
        Self::CPB_STATUS_NOT_READY,
        Self::CPB_STATUS_NO_PEER_SESSION,
        Self::CPB_STATUS_TRANSFER_LIMIT,
        Self::CPB_STATUS_UNKNOWN_TRANSFER,
        Self::CPB_STATUS_NUMBER_EXHAUSTED,
        Self::CPB_STATUS_CAPACITY,
        Self::CPB_STATUS_STOPPED,
        Self::CPB_STATUS_NOT_HOST,
        Self::CPB_STATUS_STORAGE_FAILED,
        Self::CPB_STATUS_INVALID_RECORD,
        Self::CPB_STATUS_INTERNAL,
        Self::CPB_STATUS_NOT_BUILT,
        Self::CPB_STATUS_SIGNATURE_CANCELLED,
        Self::CPB_STATUS_HOST_MAY_LACK_MEMORY,
        Self::CPB_STATUS_NOT_IN_SUITE,
        Self::CPB_STATUS_RECORD_TOO_NEW,
        Self::CPB_STATUS_PEER_KEY_REVOKED,
        Self::CPB_STATUS_PEER_KEY_COPIED,
        Self::CPB_STATUS_SHORT_CODE_WINDOW_CLOSED,
        Self::CPB_STATUS_KEY_NOT_ERASED,
        Self::CPB_STATUS_GROUP_CLOSED,
        Self::CPB_STATUS_SEED_NOT_STORED,
        Self::CPB_STATUS_BLOCKED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_STATUS_OK"),
            1 => Some("CPB_STATUS_EMPTY"),
            2 => Some("CPB_STATUS_DISCARDED"),
            3 => Some("CPB_STATUS_INVALID_ARGUMENT"),
            4 => Some("CPB_STATUS_BUFFER_TOO_SMALL"),
            5 => Some("CPB_STATUS_MEMORY_TOO_SMALL"),
            6 => Some("CPB_STATUS_MISALIGNED_MEMORY"),
            7 => Some("CPB_STATUS_UNSUPPORTED_CIPHER_SUITE"),
            8 => Some("CPB_STATUS_NEEDS_ENTROPY"),
            9 => Some("CPB_STATUS_WRONG_STATE"),
            10 => Some("CPB_STATUS_NOT_PERMITTED"),
            11 => Some("CPB_STATUS_SUSPENDED"),
            12 => Some("CPB_STATUS_NOT_READY"),
            13 => Some("CPB_STATUS_NO_PEER_SESSION"),
            14 => Some("CPB_STATUS_TRANSFER_LIMIT"),
            15 => Some("CPB_STATUS_UNKNOWN_TRANSFER"),
            16 => Some("CPB_STATUS_NUMBER_EXHAUSTED"),
            17 => Some("CPB_STATUS_CAPACITY"),
            18 => Some("CPB_STATUS_STOPPED"),
            19 => Some("CPB_STATUS_NOT_HOST"),
            20 => Some("CPB_STATUS_STORAGE_FAILED"),
            21 => Some("CPB_STATUS_INVALID_RECORD"),
            22 => Some("CPB_STATUS_INTERNAL"),
            23 => Some("CPB_STATUS_NOT_BUILT"),
            24 => Some("CPB_STATUS_SIGNATURE_CANCELLED"),
            26 => Some("CPB_STATUS_HOST_MAY_LACK_MEMORY"),
            27 => Some("CPB_STATUS_NOT_IN_SUITE"),
            28 => Some("CPB_STATUS_RECORD_TOO_NEW"),
            29 => Some("CPB_STATUS_PEER_KEY_REVOKED"),
            30 => Some("CPB_STATUS_PEER_KEY_COPIED"),
            31 => Some("CPB_STATUS_SHORT_CODE_WINDOW_CLOSED"),
            32 => Some("CPB_STATUS_KEY_NOT_ERASED"),
            33 => Some("CPB_STATUS_GROUP_CLOSED"),
            34 => Some("CPB_STATUS_SEED_NOT_STORED"),
            25 => Some("CPB_STATUS_BLOCKED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_status {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_status({})", self.0),
        }
    }
}

/// `cpb_diagnostics_mode` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_diagnostics_mode(pub u32);

impl cpb_diagnostics_mode {
    pub const CPB_DIAGNOSTICS_FOLLOW_BUILD: Self = Self(0);
    pub const CPB_DIAGNOSTICS_RELEASE: Self = Self(1);
    pub const CPB_DIAGNOSTICS_DEBUG: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_DIAGNOSTICS_FOLLOW_BUILD, Self::CPB_DIAGNOSTICS_RELEASE, Self::CPB_DIAGNOSTICS_DEBUG];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_DIAGNOSTICS_FOLLOW_BUILD"),
            1 => Some("CPB_DIAGNOSTICS_RELEASE"),
            2 => Some("CPB_DIAGNOSTICS_DEBUG"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_diagnostics_mode {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_diagnostics_mode({})", self.0),
        }
    }
}

/// `cpb_error_class` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_error_class(pub u32);

impl cpb_error_class {
    pub const CPB_ERROR_CLASS_NONE: Self = Self(0);
    pub const CPB_ERROR_CLASS_EXPECTED: Self = Self(1);
    pub const CPB_ERROR_CLASS_RETRY_LATER: Self = Self(2);
    pub const CPB_ERROR_CLASS_NEEDS_PERSON: Self = Self(3);
    pub const CPB_ERROR_CLASS_UNRECOVERABLE: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 5] = [
        Self::CPB_ERROR_CLASS_NONE,
        Self::CPB_ERROR_CLASS_EXPECTED,
        Self::CPB_ERROR_CLASS_RETRY_LATER,
        Self::CPB_ERROR_CLASS_NEEDS_PERSON,
        Self::CPB_ERROR_CLASS_UNRECOVERABLE,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_ERROR_CLASS_NONE"),
            1 => Some("CPB_ERROR_CLASS_EXPECTED"),
            2 => Some("CPB_ERROR_CLASS_RETRY_LATER"),
            3 => Some("CPB_ERROR_CLASS_NEEDS_PERSON"),
            4 => Some("CPB_ERROR_CLASS_UNRECOVERABLE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_error_class {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_error_class({})", self.0),
        }
    }
}

/// `cpb_build_feature` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_build_feature(pub u32);

impl cpb_build_feature {
    pub const CPB_BUILD_FEATURE_HOST: Self = Self(1);
    pub const CPB_BUILD_FEATURE_TOOL: Self = Self(2);
    pub const CPB_BUILD_FEATURE_KEY_IN_LIBRARY: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_BUILD_FEATURE_HOST, Self::CPB_BUILD_FEATURE_TOOL, Self::CPB_BUILD_FEATURE_KEY_IN_LIBRARY];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_BUILD_FEATURE_HOST"),
            2 => Some("CPB_BUILD_FEATURE_TOOL"),
            4 => Some("CPB_BUILD_FEATURE_KEY_IN_LIBRARY"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_build_feature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_build_feature({})", self.0),
        }
    }
}

/// `cpb_log_level` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_log_level(pub u32);

impl cpb_log_level {
    pub const CPB_LOG_ERROR: Self = Self(0);
    pub const CPB_LOG_WARNING: Self = Self(1);
    pub const CPB_LOG_NOTICE: Self = Self(2);
    pub const CPB_LOG_DEBUG: Self = Self(3);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 4] = [Self::CPB_LOG_ERROR, Self::CPB_LOG_WARNING, Self::CPB_LOG_NOTICE, Self::CPB_LOG_DEBUG];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_LOG_ERROR"),
            1 => Some("CPB_LOG_WARNING"),
            2 => Some("CPB_LOG_NOTICE"),
            3 => Some("CPB_LOG_DEBUG"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_log_level {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_log_level({})", self.0),
        }
    }
}

/// `cpb_check` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_check(pub u32);

impl cpb_check {
    pub const CPB_CHECK_NONE: Self = Self(0);
    pub const CPB_CHECK_MAJOR_VERSION: Self = Self(1);
    pub const CPB_CHECK_UNKNOWN_KIND: Self = Self(2);
    pub const CPB_CHECK_CIPHER_SUITE: Self = Self(3);
    pub const CPB_CHECK_LENGTH: Self = Self(4);
    pub const CPB_CHECK_MALFORMED: Self = Self(5);
    pub const CPB_CHECK_SIGNATURE: Self = Self(6);
    pub const CPB_CHECK_DECAPSULATION: Self = Self(7);
    pub const CPB_CHECK_PACKET_KEY: Self = Self(8);
    pub const CPB_CHECK_PACKET_KIND_FOR_KEY: Self = Self(9);
    pub const CPB_CHECK_FAILED_AUTHENTICATION_LIMIT: Self = Self(10);
    pub const CPB_CHECK_ADDRESSEE: Self = Self(11);
    pub const CPB_CHECK_PERMISSION: Self = Self(12);
    pub const CPB_CHECK_SUSPENSION: Self = Self(13);
    pub const CPB_CHECK_CERTIFICATE_FIRST: Self = Self(14);
    pub const CPB_CHECK_SESSION: Self = Self(15);
    pub const CPB_CHECK_GROUP_STATE_NUMBER: Self = Self(16);
    pub const CPB_CHECK_CONFLICTING_GROUP_STATE: Self = Self(17);
    pub const CPB_CHECK_EPOCH: Self = Self(18);
    pub const CPB_CHECK_THRESHOLD: Self = Self(19);
    pub const CPB_CHECK_TRANSFER_LENGTH: Self = Self(20);
    pub const CPB_CHECK_ONCE: Self = Self(21);
    pub const CPB_CHECK_COPIED_KEY: Self = Self(22);
    pub const CPB_CHECK_GROUP_CLOSED: Self = Self(23);
    pub const CPB_CHECK_STOPPED: Self = Self(24);
    pub const CPB_CHECK_INCLUSION_PROOF: Self = Self(25);
    pub const CPB_CHECK_LINE_NOT_HELD: Self = Self(26);
    pub const CPB_CHECK_BOOTSTRAPPING_CODE: Self = Self(27);
    pub const CPB_CHECK_HOST: Self = Self(28);
    pub const CPB_CHECK_OWNER_REQUEST: Self = Self(29);
    pub const CPB_CHECK_KEY_REVOKED: Self = Self(31);
    pub const CPB_CHECK_SHORT_CODE: Self = Self(32);
    pub const CPB_CHECK_ABSENCE_PROOF: Self = Self(33);
    pub const CPB_CHECK_NEXT_OWNER_KEY: Self = Self(34);
    pub const CPB_CHECK_CAPACITY: Self = Self(30);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 35] = [
        Self::CPB_CHECK_NONE,
        Self::CPB_CHECK_MAJOR_VERSION,
        Self::CPB_CHECK_UNKNOWN_KIND,
        Self::CPB_CHECK_CIPHER_SUITE,
        Self::CPB_CHECK_LENGTH,
        Self::CPB_CHECK_MALFORMED,
        Self::CPB_CHECK_SIGNATURE,
        Self::CPB_CHECK_DECAPSULATION,
        Self::CPB_CHECK_PACKET_KEY,
        Self::CPB_CHECK_PACKET_KIND_FOR_KEY,
        Self::CPB_CHECK_FAILED_AUTHENTICATION_LIMIT,
        Self::CPB_CHECK_ADDRESSEE,
        Self::CPB_CHECK_PERMISSION,
        Self::CPB_CHECK_SUSPENSION,
        Self::CPB_CHECK_CERTIFICATE_FIRST,
        Self::CPB_CHECK_SESSION,
        Self::CPB_CHECK_GROUP_STATE_NUMBER,
        Self::CPB_CHECK_CONFLICTING_GROUP_STATE,
        Self::CPB_CHECK_EPOCH,
        Self::CPB_CHECK_THRESHOLD,
        Self::CPB_CHECK_TRANSFER_LENGTH,
        Self::CPB_CHECK_ONCE,
        Self::CPB_CHECK_COPIED_KEY,
        Self::CPB_CHECK_GROUP_CLOSED,
        Self::CPB_CHECK_STOPPED,
        Self::CPB_CHECK_INCLUSION_PROOF,
        Self::CPB_CHECK_LINE_NOT_HELD,
        Self::CPB_CHECK_BOOTSTRAPPING_CODE,
        Self::CPB_CHECK_HOST,
        Self::CPB_CHECK_OWNER_REQUEST,
        Self::CPB_CHECK_KEY_REVOKED,
        Self::CPB_CHECK_SHORT_CODE,
        Self::CPB_CHECK_ABSENCE_PROOF,
        Self::CPB_CHECK_NEXT_OWNER_KEY,
        Self::CPB_CHECK_CAPACITY,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_CHECK_NONE"),
            1 => Some("CPB_CHECK_MAJOR_VERSION"),
            2 => Some("CPB_CHECK_UNKNOWN_KIND"),
            3 => Some("CPB_CHECK_CIPHER_SUITE"),
            4 => Some("CPB_CHECK_LENGTH"),
            5 => Some("CPB_CHECK_MALFORMED"),
            6 => Some("CPB_CHECK_SIGNATURE"),
            7 => Some("CPB_CHECK_DECAPSULATION"),
            8 => Some("CPB_CHECK_PACKET_KEY"),
            9 => Some("CPB_CHECK_PACKET_KIND_FOR_KEY"),
            10 => Some("CPB_CHECK_FAILED_AUTHENTICATION_LIMIT"),
            11 => Some("CPB_CHECK_ADDRESSEE"),
            12 => Some("CPB_CHECK_PERMISSION"),
            13 => Some("CPB_CHECK_SUSPENSION"),
            14 => Some("CPB_CHECK_CERTIFICATE_FIRST"),
            15 => Some("CPB_CHECK_SESSION"),
            16 => Some("CPB_CHECK_GROUP_STATE_NUMBER"),
            17 => Some("CPB_CHECK_CONFLICTING_GROUP_STATE"),
            18 => Some("CPB_CHECK_EPOCH"),
            19 => Some("CPB_CHECK_THRESHOLD"),
            20 => Some("CPB_CHECK_TRANSFER_LENGTH"),
            21 => Some("CPB_CHECK_ONCE"),
            22 => Some("CPB_CHECK_COPIED_KEY"),
            23 => Some("CPB_CHECK_GROUP_CLOSED"),
            24 => Some("CPB_CHECK_STOPPED"),
            25 => Some("CPB_CHECK_INCLUSION_PROOF"),
            26 => Some("CPB_CHECK_LINE_NOT_HELD"),
            27 => Some("CPB_CHECK_BOOTSTRAPPING_CODE"),
            28 => Some("CPB_CHECK_HOST"),
            29 => Some("CPB_CHECK_OWNER_REQUEST"),
            31 => Some("CPB_CHECK_KEY_REVOKED"),
            32 => Some("CPB_CHECK_SHORT_CODE"),
            33 => Some("CPB_CHECK_ABSENCE_PROOF"),
            34 => Some("CPB_CHECK_NEXT_OWNER_KEY"),
            30 => Some("CPB_CHECK_CAPACITY"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_check {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_check({})", self.0),
        }
    }
}

/// `cpb_cipher_suite` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_cipher_suite(pub u32);

impl cpb_cipher_suite {
    pub const CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256: Self = Self(1);
    pub const CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING: Self = Self(2);
    pub const CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING: Self = Self(3);
    pub const CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384: Self = Self(4);
    pub const CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM: Self = Self(5);
    pub const CPB_CIPHER_SUITE_SM2_SM4GCM_SM3: Self = Self(6);
    pub const CPB_CIPHER_SUITE_PRIVATE_USE_FIRST: Self = Self(61440);
    pub const CPB_CIPHER_SUITE_PRIVATE_USE_LAST: Self = Self(65535);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 8] = [
        Self::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256,
        Self::CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING,
        Self::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING,
        Self::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384,
        Self::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM,
        Self::CPB_CIPHER_SUITE_SM2_SM4GCM_SM3,
        Self::CPB_CIPHER_SUITE_PRIVATE_USE_FIRST,
        Self::CPB_CIPHER_SUITE_PRIVATE_USE_LAST,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256"),
            2 => Some("CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING"),
            3 => Some("CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING"),
            4 => Some("CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384"),
            5 => Some("CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM"),
            6 => Some("CPB_CIPHER_SUITE_SM2_SM4GCM_SM3"),
            61440 => Some("CPB_CIPHER_SUITE_PRIVATE_USE_FIRST"),
            65535 => Some("CPB_CIPHER_SUITE_PRIVATE_USE_LAST"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_cipher_suite {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_cipher_suite({})", self.0),
        }
    }
}

/// `cpb_message_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_message_kind(pub u32);

impl cpb_message_kind {
    pub const CPB_MESSAGE_GROUP_STATE: Self = Self(1);
    pub const CPB_MESSAGE_FULL_GROUP_STATE: Self = Self(2);
    pub const CPB_MESSAGE_DISPLAY_NAMES: Self = Self(3);
    pub const CPB_MESSAGE_GROUP_CLOSURE: Self = Self(4);
    pub const CPB_MESSAGE_OWNER_KEY_UPDATE: Self = Self(5);
    pub const CPB_MESSAGE_GROUP_STATE_CERTIFICATE: Self = Self(7);
    pub const CPB_MESSAGE_SESSION_ANNOUNCEMENT: Self = Self(8);
    pub const CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT: Self = Self(9);
    pub const CPB_MESSAGE_COPIED_KEY_EVIDENCE: Self = Self(10);
    pub const CPB_MESSAGE_BOOTSTRAPPING_CODE: Self = Self(11);
    pub const CPB_MESSAGE_BOOTSTRAPPING_CODE_NAMED_DEVICE: Self = Self(12);
    pub const CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE: Self = Self(13);
    pub const CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT: Self = Self(14);
    pub const CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT: Self = Self(15);
    pub const CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT: Self = Self(16);
    pub const CPB_MESSAGE_ADMISSION_REQUEST: Self = Self(17);
    pub const CPB_MESSAGE_PACKET: Self = Self(18);
    pub const CPB_MESSAGE_OWNER_REQUEST: Self = Self(19);
    pub const CPB_MESSAGE_HOST_RESPONSE: Self = Self(20);
    pub const CPB_MESSAGE_OWNER_REQUEST_AUTHORIZATION: Self = Self(22);
    pub const CPB_MESSAGE_HOST_LINE: Self = Self(23);
    pub const CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE: Self = Self(24);
    pub const CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT: Self = Self(25);
    pub const CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT: Self = Self(26);
    pub const CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT: Self = Self(27);
    pub const CPB_MESSAGE_SHORT_CODE_CONFIRMATION: Self = Self(28);
    pub const CPB_MESSAGE_KEY_NOT_IN_GROUP: Self = Self(29);
    pub const CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE: Self = Self(30);
    pub const CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION: Self = Self(31);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 29] = [
        Self::CPB_MESSAGE_GROUP_STATE,
        Self::CPB_MESSAGE_FULL_GROUP_STATE,
        Self::CPB_MESSAGE_DISPLAY_NAMES,
        Self::CPB_MESSAGE_GROUP_CLOSURE,
        Self::CPB_MESSAGE_OWNER_KEY_UPDATE,
        Self::CPB_MESSAGE_GROUP_STATE_CERTIFICATE,
        Self::CPB_MESSAGE_SESSION_ANNOUNCEMENT,
        Self::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
        Self::CPB_MESSAGE_COPIED_KEY_EVIDENCE,
        Self::CPB_MESSAGE_BOOTSTRAPPING_CODE,
        Self::CPB_MESSAGE_BOOTSTRAPPING_CODE_NAMED_DEVICE,
        Self::CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE,
        Self::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT,
        Self::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT,
        Self::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
        Self::CPB_MESSAGE_ADMISSION_REQUEST,
        Self::CPB_MESSAGE_PACKET,
        Self::CPB_MESSAGE_OWNER_REQUEST,
        Self::CPB_MESSAGE_HOST_RESPONSE,
        Self::CPB_MESSAGE_OWNER_REQUEST_AUTHORIZATION,
        Self::CPB_MESSAGE_HOST_LINE,
        Self::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE,
        Self::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
        Self::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
        Self::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
        Self::CPB_MESSAGE_SHORT_CODE_CONFIRMATION,
        Self::CPB_MESSAGE_KEY_NOT_IN_GROUP,
        Self::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE,
        Self::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_MESSAGE_GROUP_STATE"),
            2 => Some("CPB_MESSAGE_FULL_GROUP_STATE"),
            3 => Some("CPB_MESSAGE_DISPLAY_NAMES"),
            4 => Some("CPB_MESSAGE_GROUP_CLOSURE"),
            5 => Some("CPB_MESSAGE_OWNER_KEY_UPDATE"),
            7 => Some("CPB_MESSAGE_GROUP_STATE_CERTIFICATE"),
            8 => Some("CPB_MESSAGE_SESSION_ANNOUNCEMENT"),
            9 => Some("CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT"),
            10 => Some("CPB_MESSAGE_COPIED_KEY_EVIDENCE"),
            11 => Some("CPB_MESSAGE_BOOTSTRAPPING_CODE"),
            12 => Some("CPB_MESSAGE_BOOTSTRAPPING_CODE_NAMED_DEVICE"),
            13 => Some("CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE"),
            14 => Some("CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT"),
            15 => Some("CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT"),
            16 => Some("CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT"),
            17 => Some("CPB_MESSAGE_ADMISSION_REQUEST"),
            18 => Some("CPB_MESSAGE_PACKET"),
            19 => Some("CPB_MESSAGE_OWNER_REQUEST"),
            20 => Some("CPB_MESSAGE_HOST_RESPONSE"),
            22 => Some("CPB_MESSAGE_OWNER_REQUEST_AUTHORIZATION"),
            23 => Some("CPB_MESSAGE_HOST_LINE"),
            24 => Some("CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE"),
            25 => Some("CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT"),
            26 => Some("CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT"),
            27 => Some("CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT"),
            28 => Some("CPB_MESSAGE_SHORT_CODE_CONFIRMATION"),
            29 => Some("CPB_MESSAGE_KEY_NOT_IN_GROUP"),
            30 => Some("CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE"),
            31 => Some("CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_message_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_message_kind({})", self.0),
        }
    }
}

/// `cpb_packet_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_packet_kind(pub u32);

impl cpb_packet_kind {
    pub const CPB_PACKET_SETUP: Self = Self(1);
    pub const CPB_PACKET_DATA: Self = Self(2);
    pub const CPB_PACKET_CERTIFICATE: Self = Self(3);
    pub const CPB_PACKET_GROUP_STATE_UPDATE: Self = Self(4);
    pub const CPB_PACKET_BOOTSTRAP: Self = Self(5);
    pub const CPB_PACKET_BOOTSTRAP_ACK: Self = Self(6);
    pub const CPB_PACKET_UPDATE_UNAVAILABLE: Self = Self(7);
    pub const CPB_PACKET_STATE_REQUEST: Self = Self(8);
    pub const CPB_PACKET_LINE: Self = Self(9);
    pub const CPB_PACKET_EVIDENCE: Self = Self(10);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 10] = [
        Self::CPB_PACKET_SETUP,
        Self::CPB_PACKET_DATA,
        Self::CPB_PACKET_CERTIFICATE,
        Self::CPB_PACKET_GROUP_STATE_UPDATE,
        Self::CPB_PACKET_BOOTSTRAP,
        Self::CPB_PACKET_BOOTSTRAP_ACK,
        Self::CPB_PACKET_UPDATE_UNAVAILABLE,
        Self::CPB_PACKET_STATE_REQUEST,
        Self::CPB_PACKET_LINE,
        Self::CPB_PACKET_EVIDENCE,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_PACKET_SETUP"),
            2 => Some("CPB_PACKET_DATA"),
            3 => Some("CPB_PACKET_CERTIFICATE"),
            4 => Some("CPB_PACKET_GROUP_STATE_UPDATE"),
            5 => Some("CPB_PACKET_BOOTSTRAP"),
            6 => Some("CPB_PACKET_BOOTSTRAP_ACK"),
            7 => Some("CPB_PACKET_UPDATE_UNAVAILABLE"),
            8 => Some("CPB_PACKET_STATE_REQUEST"),
            9 => Some("CPB_PACKET_LINE"),
            10 => Some("CPB_PACKET_EVIDENCE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_packet_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_packet_kind({})", self.0),
        }
    }
}

/// `cpb_destination_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_destination_kind(pub u32);

impl cpb_destination_kind {
    pub const CPB_DESTINATION_ALL_DEVICES: Self = Self(0);
    pub const CPB_DESTINATION_DEVICE: Self = Self(1);
    pub const CPB_DESTINATION_REPLY: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_DESTINATION_ALL_DEVICES, Self::CPB_DESTINATION_DEVICE, Self::CPB_DESTINATION_REPLY];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_DESTINATION_ALL_DEVICES"),
            1 => Some("CPB_DESTINATION_DEVICE"),
            2 => Some("CPB_DESTINATION_REPLY"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_destination_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_destination_kind({})", self.0),
        }
    }
}

/// `cpb_role` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_role(pub u32);

impl cpb_role {
    pub const CPB_ROLE_OUTSIDE: Self = Self(0);
    pub const CPB_ROLE_NEW_DEVICE: Self = Self(1);
    pub const CPB_ROLE_MEMBER: Self = Self(2);
    pub const CPB_ROLE_HOST: Self = Self(3);
    pub const CPB_ROLE_HOST_AFTER_CLOSURE: Self = Self(5);
    pub const CPB_ROLE_STOPPED: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 6] = [
        Self::CPB_ROLE_OUTSIDE,
        Self::CPB_ROLE_NEW_DEVICE,
        Self::CPB_ROLE_MEMBER,
        Self::CPB_ROLE_HOST,
        Self::CPB_ROLE_HOST_AFTER_CLOSURE,
        Self::CPB_ROLE_STOPPED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_ROLE_OUTSIDE"),
            1 => Some("CPB_ROLE_NEW_DEVICE"),
            2 => Some("CPB_ROLE_MEMBER"),
            3 => Some("CPB_ROLE_HOST"),
            5 => Some("CPB_ROLE_HOST_AFTER_CLOSURE"),
            4 => Some("CPB_ROLE_STOPPED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_role {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_role({})", self.0),
        }
    }
}

/// `cpb_stop_reason` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_stop_reason(pub u32);

impl cpb_stop_reason {
    pub const CPB_STOP_NONE: Self = Self(0);
    pub const CPB_STOP_OWN_KEY_COPIED: Self = Self(1);
    pub const CPB_STOP_UPDATE_UNAVAILABLE: Self = Self(2);
    pub const CPB_STOP_GROUP_CLOSED: Self = Self(3);
    pub const CPB_STOP_REMOVED: Self = Self(5);
    pub const CPB_STOP_BOOT_COUNT_EXHAUSTED: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 6] = [
        Self::CPB_STOP_NONE,
        Self::CPB_STOP_OWN_KEY_COPIED,
        Self::CPB_STOP_UPDATE_UNAVAILABLE,
        Self::CPB_STOP_GROUP_CLOSED,
        Self::CPB_STOP_REMOVED,
        Self::CPB_STOP_BOOT_COUNT_EXHAUSTED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_STOP_NONE"),
            1 => Some("CPB_STOP_OWN_KEY_COPIED"),
            2 => Some("CPB_STOP_UPDATE_UNAVAILABLE"),
            3 => Some("CPB_STOP_GROUP_CLOSED"),
            5 => Some("CPB_STOP_REMOVED"),
            4 => Some("CPB_STOP_BOOT_COUNT_EXHAUSTED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_stop_reason {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_stop_reason({})", self.0),
        }
    }
}

/// `cpb_key_location` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_key_location(pub u32);

impl cpb_key_location {
    pub const CPB_KEY_IN_LIBRARY: Self = Self(0);
    pub const CPB_KEY_EXTERNAL: Self = Self(1);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_KEY_IN_LIBRARY, Self::CPB_KEY_EXTERNAL];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_KEY_IN_LIBRARY"),
            1 => Some("CPB_KEY_EXTERNAL"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_key_location {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_key_location({})", self.0),
        }
    }
}

/// `cpb_signing_key` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_signing_key(pub u32);

impl cpb_signing_key {
    pub const CPB_SIGNING_KEY_DEVICE: Self = Self(0);
    pub const CPB_SIGNING_KEY_OWNER: Self = Self(1);
    pub const CPB_SIGNING_KEY_NEXT_OWNER: Self = Self(2);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 3] =
        [Self::CPB_SIGNING_KEY_DEVICE, Self::CPB_SIGNING_KEY_OWNER, Self::CPB_SIGNING_KEY_NEXT_OWNER];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_SIGNING_KEY_DEVICE"),
            1 => Some("CPB_SIGNING_KEY_OWNER"),
            2 => Some("CPB_SIGNING_KEY_NEXT_OWNER"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_signing_key {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_signing_key({})", self.0),
        }
    }
}

/// `cpb_code_close_reason` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_code_close_reason(pub u32);

impl cpb_code_close_reason {
    pub const CPB_CODE_USED: Self = Self(0);
    pub const CPB_CODE_TIME_PASSED: Self = Self(1);
    pub const CPB_CODE_FAILED_CHECKS: Self = Self(2);
    pub const CPB_CODE_REVOKED: Self = Self(3);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 4] =
        [Self::CPB_CODE_USED, Self::CPB_CODE_TIME_PASSED, Self::CPB_CODE_FAILED_CHECKS, Self::CPB_CODE_REVOKED];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_CODE_USED"),
            1 => Some("CPB_CODE_TIME_PASSED"),
            2 => Some("CPB_CODE_FAILED_CHECKS"),
            3 => Some("CPB_CODE_REVOKED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_code_close_reason {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_code_close_reason({})", self.0),
        }
    }
}

/// `cpb_short_code_close_reason` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_short_code_close_reason(pub u32);

impl cpb_short_code_close_reason {
    pub const CPB_SHORT_CODE_SUCCEEDED: Self = Self(0);
    pub const CPB_SHORT_CODE_TIME_PASSED: Self = Self(1);
    pub const CPB_SHORT_CODE_FAILURES_IN_A_ROW: Self = Self(2);
    pub const CPB_SHORT_CODE_SPENT: Self = Self(3);
    pub const CPB_SHORT_CODE_CLOSED_EARLY: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 5] = [
        Self::CPB_SHORT_CODE_SUCCEEDED,
        Self::CPB_SHORT_CODE_TIME_PASSED,
        Self::CPB_SHORT_CODE_FAILURES_IN_A_ROW,
        Self::CPB_SHORT_CODE_SPENT,
        Self::CPB_SHORT_CODE_CLOSED_EARLY,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_SHORT_CODE_SUCCEEDED"),
            1 => Some("CPB_SHORT_CODE_TIME_PASSED"),
            2 => Some("CPB_SHORT_CODE_FAILURES_IN_A_ROW"),
            3 => Some("CPB_SHORT_CODE_SPENT"),
            4 => Some("CPB_SHORT_CODE_CLOSED_EARLY"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_short_code_close_reason {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_short_code_close_reason({})", self.0),
        }
    }
}

/// `cpb_transfer_direction` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_transfer_direction(pub u32);

impl cpb_transfer_direction {
    pub const CPB_TRANSFER_OUTGOING: Self = Self(0);
    pub const CPB_TRANSFER_INCOMING: Self = Self(1);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_TRANSFER_OUTGOING, Self::CPB_TRANSFER_INCOMING];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_TRANSFER_OUTGOING"),
            1 => Some("CPB_TRANSFER_INCOMING"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_transfer_direction {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_transfer_direction({})", self.0),
        }
    }
}

/// `cpb_transfer_end_reason` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_transfer_end_reason(pub u32);

impl cpb_transfer_end_reason {
    pub const CPB_TRANSFER_END_GROUP_STATE_CHANGED: Self = Self(0);
    pub const CPB_TRANSFER_END_SESSION_ENDED: Self = Self(1);
    pub const CPB_TRANSFER_END_PEER_RESTARTED: Self = Self(2);
    pub const CPB_TRANSFER_END_PEER_KEY_COPIED: Self = Self(3);
    pub const CPB_TRANSFER_END_PEER_KEY_REVOKED: Self = Self(5);
    pub const CPB_TRANSFER_END_FORGOTTEN: Self = Self(4);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 6] = [
        Self::CPB_TRANSFER_END_GROUP_STATE_CHANGED,
        Self::CPB_TRANSFER_END_SESSION_ENDED,
        Self::CPB_TRANSFER_END_PEER_RESTARTED,
        Self::CPB_TRANSFER_END_PEER_KEY_COPIED,
        Self::CPB_TRANSFER_END_PEER_KEY_REVOKED,
        Self::CPB_TRANSFER_END_FORGOTTEN,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_TRANSFER_END_GROUP_STATE_CHANGED"),
            1 => Some("CPB_TRANSFER_END_SESSION_ENDED"),
            2 => Some("CPB_TRANSFER_END_PEER_RESTARTED"),
            3 => Some("CPB_TRANSFER_END_PEER_KEY_COPIED"),
            5 => Some("CPB_TRANSFER_END_PEER_KEY_REVOKED"),
            4 => Some("CPB_TRANSFER_END_FORGOTTEN"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_transfer_end_reason {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_transfer_end_reason({})", self.0),
        }
    }
}

/// `cpb_record_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_record_kind(pub u32);

impl cpb_record_kind {
    pub const CPB_RECORD_DEVICE_KEY: Self = Self(1);
    pub const CPB_RECORD_BOOT_COUNT_AND_SEED: Self = Self(2);
    pub const CPB_RECORD_GROUP: Self = Self(3);
    pub const CPB_RECORD_GROUP_STATE: Self = Self(4);
    pub const CPB_RECORD_OWN_LINE: Self = Self(5);
    pub const CPB_RECORD_HOST_LINE: Self = Self(6);
    pub const CPB_RECORD_CERTIFICATE_NUMBER: Self = Self(7);
    pub const CPB_RECORD_SHOWN_GROUP_STATE: Self = Self(8);
    pub const CPB_RECORD_COPIED_KEY_EVIDENCE: Self = Self(9);
    pub const CPB_RECORD_COPIED_KEY_REFERENCE: Self = Self(10);
    pub const CPB_RECORD_UPDATE_UNAVAILABLE: Self = Self(11);
    pub const CPB_RECORD_REMOVED: Self = Self(26);
    pub const CPB_RECORD_SHORT_CODE_REGISTRATION: Self = Self(27);
    pub const CPB_RECORD_SHORT_CODE_FAILURES: Self = Self(28);
    pub const CPB_RECORD_NEXT_OWNER_KEY: Self = Self(29);
    pub const CPB_RECORD_GROUP_CLOSURE: Self = Self(12);
    pub const CPB_RECORD_FULL_GROUP_STATE: Self = Self(13);
    pub const CPB_RECORD_GROUP_STATE_CERTIFICATE: Self = Self(15);
    pub const CPB_RECORD_OWNER_KEY_UPDATE: Self = Self(16);
    pub const CPB_RECORD_OLDEST_KEPT_EPOCH: Self = Self(17);
    pub const CPB_RECORD_HOSTED_GROUP: Self = Self(18);
    pub const CPB_RECORD_ADMISSION_REQUEST: Self = Self(19);
    pub const CPB_RECORD_OWNER_KEY: Self = Self(20);
    pub const CPB_RECORD_TOOL_GROUP: Self = Self(21);
    pub const CPB_RECORD_TOOL_GROUP_STATE: Self = Self(22);
    pub const CPB_RECORD_TOOL_OWNER_KEY_UPDATE: Self = Self(23);
    pub const CPB_RECORD_TOOL_OWNER_KEY_UPDATES_HASH: Self = Self(24);
    pub const CPB_RECORD_TOOL_RANDOM_SEED: Self = Self(30);
    pub const CPB_RECORD_TOOL_GROUP_CLOSURE: Self = Self(25);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 29] = [
        Self::CPB_RECORD_DEVICE_KEY,
        Self::CPB_RECORD_BOOT_COUNT_AND_SEED,
        Self::CPB_RECORD_GROUP,
        Self::CPB_RECORD_GROUP_STATE,
        Self::CPB_RECORD_OWN_LINE,
        Self::CPB_RECORD_HOST_LINE,
        Self::CPB_RECORD_CERTIFICATE_NUMBER,
        Self::CPB_RECORD_SHOWN_GROUP_STATE,
        Self::CPB_RECORD_COPIED_KEY_EVIDENCE,
        Self::CPB_RECORD_COPIED_KEY_REFERENCE,
        Self::CPB_RECORD_UPDATE_UNAVAILABLE,
        Self::CPB_RECORD_REMOVED,
        Self::CPB_RECORD_SHORT_CODE_REGISTRATION,
        Self::CPB_RECORD_SHORT_CODE_FAILURES,
        Self::CPB_RECORD_NEXT_OWNER_KEY,
        Self::CPB_RECORD_GROUP_CLOSURE,
        Self::CPB_RECORD_FULL_GROUP_STATE,
        Self::CPB_RECORD_GROUP_STATE_CERTIFICATE,
        Self::CPB_RECORD_OWNER_KEY_UPDATE,
        Self::CPB_RECORD_OLDEST_KEPT_EPOCH,
        Self::CPB_RECORD_HOSTED_GROUP,
        Self::CPB_RECORD_ADMISSION_REQUEST,
        Self::CPB_RECORD_OWNER_KEY,
        Self::CPB_RECORD_TOOL_GROUP,
        Self::CPB_RECORD_TOOL_GROUP_STATE,
        Self::CPB_RECORD_TOOL_OWNER_KEY_UPDATE,
        Self::CPB_RECORD_TOOL_OWNER_KEY_UPDATES_HASH,
        Self::CPB_RECORD_TOOL_RANDOM_SEED,
        Self::CPB_RECORD_TOOL_GROUP_CLOSURE,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("CPB_RECORD_DEVICE_KEY"),
            2 => Some("CPB_RECORD_BOOT_COUNT_AND_SEED"),
            3 => Some("CPB_RECORD_GROUP"),
            4 => Some("CPB_RECORD_GROUP_STATE"),
            5 => Some("CPB_RECORD_OWN_LINE"),
            6 => Some("CPB_RECORD_HOST_LINE"),
            7 => Some("CPB_RECORD_CERTIFICATE_NUMBER"),
            8 => Some("CPB_RECORD_SHOWN_GROUP_STATE"),
            9 => Some("CPB_RECORD_COPIED_KEY_EVIDENCE"),
            10 => Some("CPB_RECORD_COPIED_KEY_REFERENCE"),
            11 => Some("CPB_RECORD_UPDATE_UNAVAILABLE"),
            26 => Some("CPB_RECORD_REMOVED"),
            27 => Some("CPB_RECORD_SHORT_CODE_REGISTRATION"),
            28 => Some("CPB_RECORD_SHORT_CODE_FAILURES"),
            29 => Some("CPB_RECORD_NEXT_OWNER_KEY"),
            12 => Some("CPB_RECORD_GROUP_CLOSURE"),
            13 => Some("CPB_RECORD_FULL_GROUP_STATE"),
            15 => Some("CPB_RECORD_GROUP_STATE_CERTIFICATE"),
            16 => Some("CPB_RECORD_OWNER_KEY_UPDATE"),
            17 => Some("CPB_RECORD_OLDEST_KEPT_EPOCH"),
            18 => Some("CPB_RECORD_HOSTED_GROUP"),
            19 => Some("CPB_RECORD_ADMISSION_REQUEST"),
            20 => Some("CPB_RECORD_OWNER_KEY"),
            21 => Some("CPB_RECORD_TOOL_GROUP"),
            22 => Some("CPB_RECORD_TOOL_GROUP_STATE"),
            23 => Some("CPB_RECORD_TOOL_OWNER_KEY_UPDATE"),
            24 => Some("CPB_RECORD_TOOL_OWNER_KEY_UPDATES_HASH"),
            30 => Some("CPB_RECORD_TOOL_RANDOM_SEED"),
            25 => Some("CPB_RECORD_TOOL_GROUP_CLOSURE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_record_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_record_kind({})", self.0),
        }
    }
}

/// `cpb_store_operation` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_store_operation(pub u32);

impl cpb_store_operation {
    pub const CPB_STORE_WRITE: Self = Self(0);
    pub const CPB_STORE_DELETE: Self = Self(1);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_STORE_WRITE, Self::CPB_STORE_DELETE];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_STORE_WRITE"),
            1 => Some("CPB_STORE_DELETE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_store_operation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_store_operation({})", self.0),
        }
    }
}

/// `cpb_event_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_event_kind(pub u32);

impl cpb_event_kind {
    pub const CPB_EVENT_SESSION_STARTED: Self = Self(0);
    pub const CPB_EVENT_READY: Self = Self(1);
    pub const CPB_EVENT_GROUP_STATE_ACCEPTED: Self = Self(2);
    pub const CPB_EVENT_EPOCH_CHANGED: Self = Self(3);
    pub const CPB_EVENT_PEER_SESSION_STARTED: Self = Self(4);
    pub const CPB_EVENT_PEER_DISPLAY_NAME: Self = Self(5);
    pub const CPB_EVENT_TRANSFER_OPENED: Self = Self(6);
    pub const CPB_EVENT_PACKET_ACCEPTED: Self = Self(7);
    pub const CPB_EVENT_TRANSFER_ENDED: Self = Self(8);
    pub const CPB_EVENT_SUSPENSION_CHANGED: Self = Self(9);
    pub const CPB_EVENT_COPIED_KEY_EVIDENCE: Self = Self(10);
    pub const CPB_EVENT_STOPPED: Self = Self(11);
    pub const CPB_EVENT_KEY_DROPPED: Self = Self(12);
    pub const CPB_EVENT_BOOTSTRAPPED: Self = Self(13);
    pub const CPB_EVENT_ADMISSION_REQUEST_HELD: Self = Self(14);
    pub const CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED: Self = Self(15);
    pub const CPB_EVENT_HOST_NEEDS_MEMORY: Self = Self(16);
    pub const CPB_EVENT_KEY_REVOCATION_CHANGED: Self = Self(18);
    pub const CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED: Self = Self(19);
    pub const CPB_EVENT_SHORT_CODE_WINDOW_CLOSED: Self = Self(20);
    pub const CPB_EVENT_HOST_LOST: Self = Self(21);
    pub const CPB_EVENT_GROUP_CLOSED: Self = Self(22);
    pub const CPB_EVENT_TRANSFER_WRITABLE: Self = Self(17);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 23] = [
        Self::CPB_EVENT_SESSION_STARTED,
        Self::CPB_EVENT_READY,
        Self::CPB_EVENT_GROUP_STATE_ACCEPTED,
        Self::CPB_EVENT_EPOCH_CHANGED,
        Self::CPB_EVENT_PEER_SESSION_STARTED,
        Self::CPB_EVENT_PEER_DISPLAY_NAME,
        Self::CPB_EVENT_TRANSFER_OPENED,
        Self::CPB_EVENT_PACKET_ACCEPTED,
        Self::CPB_EVENT_TRANSFER_ENDED,
        Self::CPB_EVENT_SUSPENSION_CHANGED,
        Self::CPB_EVENT_COPIED_KEY_EVIDENCE,
        Self::CPB_EVENT_STOPPED,
        Self::CPB_EVENT_KEY_DROPPED,
        Self::CPB_EVENT_BOOTSTRAPPED,
        Self::CPB_EVENT_ADMISSION_REQUEST_HELD,
        Self::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED,
        Self::CPB_EVENT_HOST_NEEDS_MEMORY,
        Self::CPB_EVENT_KEY_REVOCATION_CHANGED,
        Self::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED,
        Self::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED,
        Self::CPB_EVENT_HOST_LOST,
        Self::CPB_EVENT_GROUP_CLOSED,
        Self::CPB_EVENT_TRANSFER_WRITABLE,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_EVENT_SESSION_STARTED"),
            1 => Some("CPB_EVENT_READY"),
            2 => Some("CPB_EVENT_GROUP_STATE_ACCEPTED"),
            3 => Some("CPB_EVENT_EPOCH_CHANGED"),
            4 => Some("CPB_EVENT_PEER_SESSION_STARTED"),
            5 => Some("CPB_EVENT_PEER_DISPLAY_NAME"),
            6 => Some("CPB_EVENT_TRANSFER_OPENED"),
            7 => Some("CPB_EVENT_PACKET_ACCEPTED"),
            8 => Some("CPB_EVENT_TRANSFER_ENDED"),
            9 => Some("CPB_EVENT_SUSPENSION_CHANGED"),
            10 => Some("CPB_EVENT_COPIED_KEY_EVIDENCE"),
            11 => Some("CPB_EVENT_STOPPED"),
            12 => Some("CPB_EVENT_KEY_DROPPED"),
            13 => Some("CPB_EVENT_BOOTSTRAPPED"),
            14 => Some("CPB_EVENT_ADMISSION_REQUEST_HELD"),
            15 => Some("CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED"),
            16 => Some("CPB_EVENT_HOST_NEEDS_MEMORY"),
            18 => Some("CPB_EVENT_KEY_REVOCATION_CHANGED"),
            19 => Some("CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED"),
            20 => Some("CPB_EVENT_SHORT_CODE_WINDOW_CLOSED"),
            21 => Some("CPB_EVENT_HOST_LOST"),
            22 => Some("CPB_EVENT_GROUP_CLOSED"),
            17 => Some("CPB_EVENT_TRANSFER_WRITABLE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_event_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_event_kind({})", self.0),
        }
    }
}

/// `cpb_tool_event_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_tool_event_kind(pub u32);

impl cpb_tool_event_kind {
    pub const CPB_TOOL_EVENT_GROUP_STATE_APPROVED: Self = Self(0);
    pub const CPB_TOOL_EVENT_EPOCH_STARTED: Self = Self(1);
    pub const CPB_TOOL_EVENT_REQUEST_ANSWERED: Self = Self(2);
    pub const CPB_TOOL_EVENT_ADMISSION_REQUEST: Self = Self(3);
    pub const CPB_TOOL_EVENT_GROUP_CLOSURE_READY: Self = Self(4);
    pub const CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED: Self = Self(6);
    pub const CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED: Self = Self(5);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 7] = [
        Self::CPB_TOOL_EVENT_GROUP_STATE_APPROVED,
        Self::CPB_TOOL_EVENT_EPOCH_STARTED,
        Self::CPB_TOOL_EVENT_REQUEST_ANSWERED,
        Self::CPB_TOOL_EVENT_ADMISSION_REQUEST,
        Self::CPB_TOOL_EVENT_GROUP_CLOSURE_READY,
        Self::CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED,
        Self::CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED,
    ];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_TOOL_EVENT_GROUP_STATE_APPROVED"),
            1 => Some("CPB_TOOL_EVENT_EPOCH_STARTED"),
            2 => Some("CPB_TOOL_EVENT_REQUEST_ANSWERED"),
            3 => Some("CPB_TOOL_EVENT_ADMISSION_REQUEST"),
            4 => Some("CPB_TOOL_EVENT_GROUP_CLOSURE_READY"),
            6 => Some("CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED"),
            5 => Some("CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_tool_event_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_tool_event_kind({})", self.0),
        }
    }
}

/// `cpb_draft_kind` of the header: a 32-bit number with named values.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct cpb_draft_kind(pub u32);

impl cpb_draft_kind {
    pub const CPB_DRAFT_NEXT: Self = Self(0);
    pub const CPB_DRAFT_ALTERNATE: Self = Self(1);

    /// Every value of the header, in its order.
    pub const ALL: [Self; 2] = [Self::CPB_DRAFT_NEXT, Self::CPB_DRAFT_ALTERNATE];

    /// The name of the value in the header, or None for a value the header does not have.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0 => Some("CPB_DRAFT_NEXT"),
            1 => Some("CPB_DRAFT_ALTERNATE"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for cpb_draft_kind {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => formatter.write_str(name),
            None => write!(formatter, "cpb_draft_kind({})", self.0),
        }
    }
}

// ------------------------------------------------------------------ objects

/// `cpb_core` of the header: an object the application never looks into.
#[repr(C)]
#[derive(Debug)]
pub struct cpb_core {
    _private: [u8; 0],
}

/// `cpb_tool` of the header: an object the application never looks into.
#[repr(C)]
#[derive(Debug)]
pub struct cpb_tool {
    _private: [u8; 0],
}

// --------------------------------------------------------------- structures

/// `cpb_bytes` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_bytes {
    pub bytes: *const u8,
    pub length: usize,
}

impl Default for cpb_bytes {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_suite_lengths` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_suite_lengths {
    pub struct_size: u32,
    pub device_public_key: u32,
    pub device_signature: u32,
    pub owner_public_key: u32,
    pub owner_signature: u32,
    pub hash: u32,
    pub short_code_digits: u32,
}

impl Default for cpb_suite_lengths {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_key_reference` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_key_reference {
    pub length: u8,
    pub bytes: [u8; CPB_MAX_HASH_LENGTH as usize],
}

impl Default for cpb_key_reference {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_transport_address` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_transport_address {
    pub length: u8,
    pub bytes: [u8; CPB_MAX_TRANSPORT_ADDRESS_LENGTH as usize],
}

impl Default for cpb_transport_address {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_destination` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_destination {
    pub kind: cpb_destination_kind,
    pub device: cpb_key_reference,
    pub transport_address: cpb_transport_address,
}

impl Default for cpb_destination {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_transmit` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_transmit {
    pub struct_size: u32,
    pub destination: cpb_destination,
    pub message_length: u64,
    pub offset: u64,
    pub part: cpb_bytes,
}

impl Default for cpb_transmit {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_store` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_store {
    pub struct_size: u32,
    pub store_id: u32,
    pub operation: cpb_store_operation,
    pub secret: bool,
    pub record_version: u16,
    pub record_kind: cpb_record_kind,
    pub record_index: u32,
    pub record_length: u64,
    pub offset: u64,
    pub part: cpb_bytes,
}

impl Default for cpb_store {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_log_record` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_log_record {
    pub struct_size: u32,
    pub level: cpb_log_level,
    pub status: cpb_status,
    pub check: cpb_check,
    pub section: *const core::ffi::c_char,
    pub message_kind: cpb_message_kind,
    pub packet_kind: cpb_packet_kind,
    pub device: cpb_key_reference,
    pub transfer_number: u32,
    pub packet_number: u32,
    pub underlying_code: i32,
    pub source_location: *const core::ffi::c_char,
    pub dropped_before: u32,
    pub time: u64,
    pub diagnostics: cpb_diagnostics_mode,
}

impl Default for cpb_log_record {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_core_limits` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_core_limits {
    pub max_peers: u32,
    pub max_open_transfers: u32,
    pub max_queued_packets: u32,
    pub receive_window: u32,
    pub max_hosted_members: u32,
    pub kept_owner_key_updates: u32,
    pub max_hosted_epochs: u32,
    pub max_admission_requests: u32,
    pub max_bootstrapping_codes: u32,
    pub max_copied_keys: u32,
    pub max_message_part: u32,
    pub max_queued_outputs: u32,
    pub max_log_records: u32,
    pub max_addresses_per_peer: u32,
}

impl Default for cpb_core_limits {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_core_config` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_core_config {
    pub struct_size: u32,
    pub cipher_suites: *const cpb_cipher_suite,
    pub cipher_suite_count: u32,
    pub limits: cpb_core_limits,
    pub device_key_location: cpb_key_location,
    pub default_receive_limit: u32,
}

impl Default for cpb_core_config {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_group_binding` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_group_binding {
    pub cipher_suite: cpb_cipher_suite,
    pub owner_key: cpb_bytes,
    pub next_owner_key_hash: cpb_bytes,
    pub epoch: u16,
}

impl Default for cpb_group_binding {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_core_state` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_core_state {
    pub struct_size: u32,
    pub role: cpb_role,
    pub stop_reason: cpb_stop_reason,
    pub cipher_suite: cpb_cipher_suite,
    pub epoch: u16,
    pub group_state_number: u32,
    pub host_number: u32,
    pub boot_count: u32,
    pub ready: bool,
    pub suspended: bool,
    pub device: cpb_key_reference,
    pub state_version: u64,
    pub peer_count: u32,
}

impl Default for cpb_core_state {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_peer_state` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_peer_state {
    pub struct_size: u32,
    pub device: cpb_key_reference,
    pub is_host: bool,
    pub may_send_to: bool,
    pub may_receive_from: bool,
    pub suspended: bool,
    pub key_revoked: bool,
    pub key_copied: bool,
    pub display_name: cpb_bytes,
    pub boot_count: u32,
    pub last_received: u64,
    pub address_count: u32,
}

impl Default for cpb_peer_state {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_transfer` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_transfer {
    pub peer: cpb_key_reference,
    pub direction: cpb_transfer_direction,
    pub transfer_number: u32,
}

impl Default for cpb_transfer {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_transfer_opened` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_transfer_opened {
    pub transfer: cpb_transfer,
    pub max_transfer_length: u32,
    pub receive_limit: u32,
    pub application_protocol: u16,
}

impl Default for cpb_event_transfer_opened {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_packet_accepted` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_packet_accepted {
    pub transfer: cpb_transfer,
    pub packet_number: u32,
    pub end_of_transfer: bool,
    pub payload: cpb_bytes,
}

impl Default for cpb_event_packet_accepted {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_transfer_writable` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_transfer_writable {
    pub transfer: cpb_transfer,
    pub writable_packets: u32,
    pub next_packet_number: u32,
}

impl Default for cpb_event_transfer_writable {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_transfer_ended` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_transfer_ended {
    pub transfer: cpb_transfer,
    pub reason: cpb_transfer_end_reason,
}

impl Default for cpb_event_transfer_ended {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_group_state` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_group_state {
    pub epoch: u16,
    pub group_state_number: u32,
    pub role: cpb_role,
    pub own_display_name: cpb_bytes,
    pub group_display_name: cpb_bytes,
}

impl Default for cpb_event_group_state {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_device` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_device {
    pub device: cpb_key_reference,
    pub display_name: cpb_bytes,
    pub suspended: bool,
}

impl Default for cpb_event_device {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_stopped` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_stopped {
    pub reason: cpb_stop_reason,
}

impl Default for cpb_event_stopped {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_bootstrapping` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_bootstrapping {
    pub device: cpb_key_reference,
    pub code_number: cpb_bytes,
    pub proposed_display_name: cpb_bytes,
    pub code_id: u32,
    pub close_reason: cpb_code_close_reason,
}

impl Default for cpb_event_bootstrapping {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_short_code` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_event_short_code {
    pub failures: u32,
    pub failures_in_a_row: u32,
    pub close_reason: cpb_short_code_close_reason,
}

impl Default for cpb_event_short_code {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event` of the header.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cpb_event {
    pub struct_size: u32,
    pub kind: cpb_event_kind,
    pub state_version: u64,
    pub detail: cpb_event_detail,
}

impl Default for cpb_event {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_signature_request` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_signature_request {
    pub struct_size: u32,
    pub request_id: u32,
    pub cipher_suite: cpb_cipher_suite,
    pub signing_key: cpb_signing_key,
    pub public_key: cpb_bytes,
    pub message_kind: cpb_message_kind,
    pub purpose: *const core::ffi::c_char,
    pub signed_content: cpb_bytes,
}

impl Default for cpb_signature_request {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_key_erasure_request` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_key_erasure_request {
    pub struct_size: u32,
    pub request_id: u32,
    pub epoch: u16,
    pub public_key: cpb_bytes,
}

impl Default for cpb_key_erasure_request {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_tool_config` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_tool_config {
    pub struct_size: u32,
    pub cipher_suite: cpb_cipher_suite,
    pub owner_key_location: cpb_key_location,
    pub max_members: u32,
    pub max_message_part: u32,
    pub max_queued_outputs: u32,
    pub max_log_records: u32,
}

impl Default for cpb_tool_config {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_tool_admission_request` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_tool_admission_request {
    pub device: cpb_key_reference,
    pub device_key: cpb_bytes,
    pub proposed_display_name: cpb_bytes,
    pub code_number: cpb_bytes,
}

impl Default for cpb_tool_admission_request {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_tool_event` of the header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct cpb_tool_event {
    pub struct_size: u32,
    pub kind: cpb_tool_event_kind,
    pub epoch: u16,
    pub group_state_number: u32,
    pub admission_request: cpb_tool_admission_request,
}

impl Default for cpb_tool_event {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

/// `cpb_event_detail` of the header.
#[repr(C)]
#[derive(Clone, Copy)]
pub union cpb_event_detail {
    pub transfer_opened: cpb_event_transfer_opened,
    pub packet_accepted: cpb_event_packet_accepted,
    pub transfer_writable: cpb_event_transfer_writable,
    pub transfer_ended: cpb_event_transfer_ended,
    pub group_state: cpb_event_group_state,
    pub device: cpb_event_device,
    pub stopped: cpb_event_stopped,
    pub bootstrapping: cpb_event_bootstrapping,
    pub short_code: cpb_event_short_code,
}

impl Default for cpb_event_detail {
    fn default() -> Self {
        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which
        // all-zero bytes are a valid value: 0, false and NULL.
        unsafe { core::mem::zeroed() }
    }
}

// ---------------------------------------------------------------- functions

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
    pub fn cpb_core_bind_group(core: *mut cpb_core, group: *const cpb_group_binding) -> cpb_status;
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
    pub fn cpb_core_set_receive_limit(core: *mut cpb_core, application_protocol: u16, max_packets: u32) -> cpb_status;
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
    pub fn cpb_core_cancel_suspension(core: *mut cpb_core, now: u64, member: *const cpb_key_reference) -> cpb_status;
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
    pub fn cpb_tool_memory_size(config: *const cpb_tool_config, size: *mut usize) -> cpb_status;
    pub fn cpb_tool_init(
        tool: *mut *mut cpb_tool,
        memory: *mut core::ffi::c_void,
        memory_size: usize,
        config: *const cpb_tool_config,
    ) -> cpb_status;
    pub fn cpb_tool_wipe(tool: *mut cpb_tool) -> cpb_status;
    pub fn cpb_tool_set_diagnostics_mode(tool: *mut cpb_tool, mode: cpb_diagnostics_mode) -> cpb_status;
    pub fn cpb_tool_add_entropy(tool: *mut cpb_tool, bytes: *const u8, length: usize) -> cpb_status;
    pub fn cpb_tool_load_record(
        tool: *mut cpb_tool,
        record_kind: cpb_record_kind,
        record_index: u32,
        record_length: u64,
        offset: u64,
        bytes: *const u8,
        length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_set_external_owner_keys(
        tool: *mut cpb_tool,
        owner_key: *const u8,
        owner_key_length: usize,
        next_owner_key: *const u8,
        next_owner_key_length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_set_external_next_owner_key(
        tool: *mut cpb_tool,
        public_key: *const u8,
        length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_poll_signature_request(tool: *mut cpb_tool, request: *mut cpb_signature_request) -> cpb_status;
    pub fn cpb_tool_supply_signature(
        tool: *mut cpb_tool,
        request_id: u32,
        signature: *const u8,
        length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_cancel_signature_request(tool: *mut cpb_tool, request_id: u32) -> cpb_status;
    pub fn cpb_tool_poll_key_erasure(tool: *mut cpb_tool, request: *mut cpb_key_erasure_request) -> cpb_status;
    pub fn cpb_tool_confirm_key_erasure(
        tool: *mut cpb_tool,
        request_id: u32,
        result: cpb_status,
        underlying_code: i32,
    ) -> cpb_status;
    pub fn cpb_tool_create_group(
        tool: *mut cpb_tool,
        host_device_key: *const u8,
        length: usize,
        host_display_name: *const u8,
        name_length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_get_group(tool: *const cpb_tool, group: *mut cpb_group_binding) -> cpb_status;
    pub fn cpb_tool_draft_begin(tool: *mut cpb_tool, kind: cpb_draft_kind) -> cpb_status;
    pub fn cpb_tool_draft_add_member(
        tool: *mut cpb_tool,
        device_key: *const u8,
        key_length: usize,
        display_name: *const u8,
        name_length: usize,
        line_index: *mut u16,
    ) -> cpb_status;
    pub fn cpb_tool_draft_remove_member(tool: *mut cpb_tool, device: *const cpb_key_reference) -> cpb_status;
    pub fn cpb_tool_draft_find_member(
        tool: *const cpb_tool,
        device: *const cpb_key_reference,
        line_index: *mut u16,
    ) -> cpb_status;
    pub fn cpb_tool_draft_set_permissions(
        tool: *mut cpb_tool,
        sender_line: u16,
        first_receiver_line: u16,
        receiver_count: u16,
        allowed: bool,
    ) -> cpb_status;
    pub fn cpb_tool_draft_set_host(tool: *mut cpb_tool, host_line: u16, host_max_members: u32) -> cpb_status;
    pub fn cpb_tool_draft_set_session_lifetime(tool: *mut cpb_tool, seconds: u32) -> cpb_status;
    pub fn cpb_tool_draft_set_group_name(
        tool: *mut cpb_tool,
        display_name: *const u8,
        name_length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_approve_draft(tool: *mut cpb_tool) -> cpb_status;
    pub fn cpb_tool_update_owner_key(tool: *mut cpb_tool) -> cpb_status;
    pub fn cpb_tool_close_group(tool: *mut cpb_tool) -> cpb_status;
    pub fn cpb_tool_release_alternate_group_state(tool: *mut cpb_tool) -> cpb_status;
    pub fn cpb_tool_give_owner_key_update(tool: *mut cpb_tool, bytes: *const u8, length: usize) -> cpb_status;
    pub fn cpb_tool_request_admission_requests(tool: *mut cpb_tool) -> cpb_status;
    pub fn cpb_tool_receive(
        tool: *mut cpb_tool,
        from: *const cpb_transport_address,
        bytes: *const u8,
        length: usize,
    ) -> cpb_status;
    pub fn cpb_tool_poll_transmit(tool: *mut cpb_tool, transmit: *mut cpb_transmit) -> cpb_status;
    pub fn cpb_tool_poll_store(tool: *mut cpb_tool, store: *mut cpb_store) -> cpb_status;
    pub fn cpb_tool_confirm_store(
        tool: *mut cpb_tool,
        store_id: u32,
        result: cpb_status,
        underlying_code: i32,
    ) -> cpb_status;
    pub fn cpb_tool_poll_event(tool: *mut cpb_tool, event: *mut cpb_tool_event) -> cpb_status;
    pub fn cpb_tool_poll_log(tool: *mut cpb_tool, record: *mut cpb_log_record) -> cpb_status;
    pub fn cpb_tool_last_error(tool: *const cpb_tool, record: *mut cpb_log_record) -> cpb_status;
}
