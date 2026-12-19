// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Status codes and their classes (`api.md` 9.1, A.5): what every function of the interface
//! returns, and what the application can do about it.

/// The result of a function of the interface (`cpb_status`, `api.md` A.5). The values never
/// change within a major version of the interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// `CPB_STATUS_OK`.
    Ok,
    /// `CPB_STATUS_EMPTY`.
    Empty,
    /// `CPB_STATUS_DISCARDED`.
    Discarded,
    /// `CPB_STATUS_INVALID_ARGUMENT`.
    InvalidArgument,
    /// `CPB_STATUS_BUFFER_TOO_SMALL`.
    BufferTooSmall,
    /// `CPB_STATUS_MEMORY_TOO_SMALL`.
    MemoryTooSmall,
    /// `CPB_STATUS_MISALIGNED_MEMORY`.
    MisalignedMemory,
    /// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE`.
    UnsupportedCipherSuite,
    /// `CPB_STATUS_NEEDS_ENTROPY`.
    NeedsEntropy,
    /// `CPB_STATUS_WRONG_STATE`.
    WrongState,
    /// `CPB_STATUS_NOT_PERMITTED`.
    NotPermitted,
    /// `CPB_STATUS_SUSPENDED`.
    Suspended,
    /// `CPB_STATUS_NOT_READY`.
    NotReady,
    /// `CPB_STATUS_NO_PEER_SESSION`.
    NoPeerSession,
    /// `CPB_STATUS_TRANSFER_LIMIT`.
    TransferLimit,
    /// `CPB_STATUS_UNKNOWN_TRANSFER`.
    UnknownTransfer,
    /// `CPB_STATUS_NUMBER_EXHAUSTED`.
    NumberExhausted,
    /// `CPB_STATUS_CAPACITY`.
    Capacity,
    /// `CPB_STATUS_STOPPED`.
    Stopped,
    /// `CPB_STATUS_NOT_HOST`.
    NotHost,
    /// `CPB_STATUS_STORAGE_FAILED`.
    StorageFailed,
    /// `CPB_STATUS_INVALID_RECORD`.
    InvalidRecord,
    /// `CPB_STATUS_INTERNAL`.
    Internal,
    /// `CPB_STATUS_NOT_BUILT`.
    NotBuilt,
    /// `CPB_STATUS_SIGNATURE_CANCELLED`.
    SignatureCancelled,
    /// `CPB_STATUS_BLOCKED`.
    Blocked,
    /// `CPB_STATUS_HOST_MAY_LACK_MEMORY`.
    HostMayLackMemory,
    /// `CPB_STATUS_NOT_IN_SUITE`.
    NotInSuite,
    /// `CPB_STATUS_RECORD_TOO_NEW`.
    RecordTooNew,
    /// `CPB_STATUS_PEER_KEY_REVOKED`.
    PeerKeyRevoked,
    /// `CPB_STATUS_PEER_KEY_COPIED`.
    PeerKeyCopied,
    /// `CPB_STATUS_SHORT_CODE_WINDOW_CLOSED`.
    ShortCodeWindowClosed,
    /// `CPB_STATUS_KEY_NOT_ERASED`.
    KeyNotErased,
    /// `CPB_STATUS_GROUP_CLOSED`.
    GroupClosed,
    /// `CPB_STATUS_SEED_NOT_STORED`.
    SeedNotStored,
}

/// What the application can do about a status (`cpb_error_class`, `api.md` 9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// `CPB_ERROR_CLASS_NONE`: not an error.
    None,
    /// `CPB_ERROR_CLASS_EXPECTED`: expected on a network the attacker controls.
    Expected,
    /// `CPB_ERROR_CLASS_RETRY_LATER`: may succeed later without a person.
    RetryLater,
    /// `CPB_ERROR_CLASS_NEEDS_PERSON`: a person has to act.
    NeedsPerson,
    /// `CPB_ERROR_CLASS_UNRECOVERABLE`: cannot succeed with this object or these arguments.
    Unrecoverable,
}

impl ErrorClass {
    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Expected => 1,
            Self::RetryLater => 2,
            Self::NeedsPerson => 3,
            Self::Unrecoverable => 4,
        }
    }
}

impl Status {
    /// Every status, in order of value.
    pub const ALL: [Self; 35] = [
        Self::Ok,
        Self::Empty,
        Self::Discarded,
        Self::InvalidArgument,
        Self::BufferTooSmall,
        Self::MemoryTooSmall,
        Self::MisalignedMemory,
        Self::UnsupportedCipherSuite,
        Self::NeedsEntropy,
        Self::WrongState,
        Self::NotPermitted,
        Self::Suspended,
        Self::NotReady,
        Self::NoPeerSession,
        Self::TransferLimit,
        Self::UnknownTransfer,
        Self::NumberExhausted,
        Self::Capacity,
        Self::Stopped,
        Self::NotHost,
        Self::StorageFailed,
        Self::InvalidRecord,
        Self::Internal,
        Self::NotBuilt,
        Self::SignatureCancelled,
        Self::Blocked,
        Self::HostMayLackMemory,
        Self::NotInSuite,
        Self::RecordTooNew,
        Self::PeerKeyRevoked,
        Self::PeerKeyCopied,
        Self::ShortCodeWindowClosed,
        Self::KeyNotErased,
        Self::GroupClosed,
        Self::SeedNotStored,
    ];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Empty => 1,
            Self::Discarded => 2,
            Self::InvalidArgument => 3,
            Self::BufferTooSmall => 4,
            Self::MemoryTooSmall => 5,
            Self::MisalignedMemory => 6,
            Self::UnsupportedCipherSuite => 7,
            Self::NeedsEntropy => 8,
            Self::WrongState => 9,
            Self::NotPermitted => 10,
            Self::Suspended => 11,
            Self::NotReady => 12,
            Self::NoPeerSession => 13,
            Self::TransferLimit => 14,
            Self::UnknownTransfer => 15,
            Self::NumberExhausted => 16,
            Self::Capacity => 17,
            Self::Stopped => 18,
            Self::NotHost => 19,
            Self::StorageFailed => 20,
            Self::InvalidRecord => 21,
            Self::Internal => 22,
            Self::NotBuilt => 23,
            Self::SignatureCancelled => 24,
            Self::Blocked => 25,
            Self::HostMayLackMemory => 26,
            Self::NotInSuite => 27,
            Self::RecordTooNew => 28,
            Self::PeerKeyRevoked => 29,
            Self::PeerKeyCopied => 30,
            Self::ShortCodeWindowClosed => 31,
            Self::KeyNotErased => 32,
            Self::GroupClosed => 33,
            Self::SeedNotStored => 34,
        }
    }

    /// The status of a value of the header, if it names one.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.value() == value)
    }

    /// The class of the status, fixed by the interface (`api.md` A.5).
    #[must_use]
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::Ok | Self::Empty => ErrorClass::None,
            Self::Discarded => ErrorClass::Expected,
            Self::NeedsEntropy
            | Self::Suspended
            | Self::NotReady
            | Self::NoPeerSession
            | Self::Capacity
            | Self::StorageFailed
            | Self::Blocked
            | Self::PeerKeyRevoked
            | Self::SeedNotStored => ErrorClass::RetryLater,
            Self::NotPermitted
            | Self::SignatureCancelled
            | Self::HostMayLackMemory
            | Self::ShortCodeWindowClosed
            | Self::KeyNotErased => ErrorClass::NeedsPerson,
            Self::InvalidArgument
            | Self::BufferTooSmall
            | Self::MemoryTooSmall
            | Self::MisalignedMemory
            | Self::UnsupportedCipherSuite
            | Self::WrongState
            | Self::TransferLimit
            | Self::UnknownTransfer
            | Self::NumberExhausted
            | Self::Stopped
            | Self::NotHost
            | Self::InvalidRecord
            | Self::Internal
            | Self::NotBuilt
            | Self::NotInSuite
            | Self::RecordTooNew
            | Self::PeerKeyCopied
            | Self::GroupClosed => ErrorClass::Unrecoverable,
        }
    }

    /// The name of the status in the header, for the description of a log record in debug mode
    /// (`api.md` 9.3).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "CPB_STATUS_OK",
            Self::Empty => "CPB_STATUS_EMPTY",
            Self::Discarded => "CPB_STATUS_DISCARDED",
            Self::InvalidArgument => "CPB_STATUS_INVALID_ARGUMENT",
            Self::BufferTooSmall => "CPB_STATUS_BUFFER_TOO_SMALL",
            Self::MemoryTooSmall => "CPB_STATUS_MEMORY_TOO_SMALL",
            Self::MisalignedMemory => "CPB_STATUS_MISALIGNED_MEMORY",
            Self::UnsupportedCipherSuite => "CPB_STATUS_UNSUPPORTED_CIPHER_SUITE",
            Self::NeedsEntropy => "CPB_STATUS_NEEDS_ENTROPY",
            Self::WrongState => "CPB_STATUS_WRONG_STATE",
            Self::NotPermitted => "CPB_STATUS_NOT_PERMITTED",
            Self::Suspended => "CPB_STATUS_SUSPENDED",
            Self::NotReady => "CPB_STATUS_NOT_READY",
            Self::NoPeerSession => "CPB_STATUS_NO_PEER_SESSION",
            Self::TransferLimit => "CPB_STATUS_TRANSFER_LIMIT",
            Self::UnknownTransfer => "CPB_STATUS_UNKNOWN_TRANSFER",
            Self::NumberExhausted => "CPB_STATUS_NUMBER_EXHAUSTED",
            Self::Capacity => "CPB_STATUS_CAPACITY",
            Self::Stopped => "CPB_STATUS_STOPPED",
            Self::NotHost => "CPB_STATUS_NOT_HOST",
            Self::StorageFailed => "CPB_STATUS_STORAGE_FAILED",
            Self::InvalidRecord => "CPB_STATUS_INVALID_RECORD",
            Self::Internal => "CPB_STATUS_INTERNAL",
            Self::NotBuilt => "CPB_STATUS_NOT_BUILT",
            Self::SignatureCancelled => "CPB_STATUS_SIGNATURE_CANCELLED",
            Self::HostMayLackMemory => "CPB_STATUS_HOST_MAY_LACK_MEMORY",
            Self::NotInSuite => "CPB_STATUS_NOT_IN_SUITE",
            Self::RecordTooNew => "CPB_STATUS_RECORD_TOO_NEW",
            Self::PeerKeyRevoked => "CPB_STATUS_PEER_KEY_REVOKED",
            Self::PeerKeyCopied => "CPB_STATUS_PEER_KEY_COPIED",
            Self::ShortCodeWindowClosed => "CPB_STATUS_SHORT_CODE_WINDOW_CLOSED",
            Self::KeyNotErased => "CPB_STATUS_KEY_NOT_ERASED",
            Self::GroupClosed => "CPB_STATUS_GROUP_CLOSED",
            Self::SeedNotStored => "CPB_STATUS_SEED_NOT_STORED",
            Self::Blocked => "CPB_STATUS_BLOCKED",
        }
    }

    /// A short polite English message for people (`cpb_status_text`, `api.md` 9.1).
    #[must_use]
    pub const fn text(self) -> &'static core::ffi::CStr {
        match self {
            Self::Ok => c"Done.",
            Self::Empty => c"Nothing to give now.",
            Self::Discarded => c"A message from the network was discarded.",
            Self::InvalidArgument => c"An argument of the call is not valid.",
            Self::BufferTooSmall => c"The buffer is too small.",
            Self::MemoryTooSmall => c"The memory given is too small.",
            Self::MisalignedMemory => c"The memory given is not aligned.",
            Self::UnsupportedCipherSuite => c"This cipher suite is not supported.",
            Self::NeedsEntropy => c"Random bytes are needed first.",
            Self::WrongState => c"This call does not fit the current state.",
            Self::NotPermitted => c"The group does not permit this action.",
            Self::Suspended => c"Sending is suspended by the host.",
            Self::NotReady => c"The device is not ready to send yet.",
            Self::NoPeerSession => c"The other device is not connected.",
            Self::TransferLimit => c"The transfer has no room for this packet.",
            Self::UnknownTransfer => c"There is no such transfer.",
            Self::NumberExhausted => c"A number has reached its limit.",
            Self::Capacity => c"A table is full.",
            Self::Stopped => c"The device has stopped in this group.",
            Self::NotHost => c"This device is not the host.",
            Self::StorageFailed => c"A record could not be stored.",
            Self::InvalidRecord => c"A stored record is not valid.",
            Self::Internal => c"An internal error occurred; please report it.",
            Self::NotBuilt => c"This part is not in this build.",
            Self::SignatureCancelled => c"The signature was cancelled.",
            Self::Blocked => c"The send queue is full; try again soon.",
            Self::HostMayLackMemory => c"The chosen host may lack memory for this group.",
            Self::NotInSuite => c"This cipher suite does not offer this.",
            Self::RecordTooNew => c"A stored record needs a newer library.",
            Self::PeerKeyRevoked => c"The other device's key is revoked.",
            Self::PeerKeyCopied => c"The other device's key was copied.",
            Self::ShortCodeWindowClosed => c"No short code window is open.",
            Self::KeyNotErased => c"An old owner key could not be erased.",
            Self::GroupClosed => c"The group is closed.",
            Self::SeedNotStored => c"Waiting for the random seed to be stored.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_run_without_gaps() {
        for (index, status) in Status::ALL.into_iter().enumerate() {
            assert_eq!(status.value(), u32::try_from(index).unwrap());
            assert_eq!(Status::from_value(status.value()), Some(status));
            assert!(!status.text().is_empty());
        }
        assert_eq!(Status::from_value(35), None);
    }
}
