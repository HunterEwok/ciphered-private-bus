// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `cpb_protocols_status` and the other enumerations of the header, as values of the protocols.

use core::ffi::CStr;

use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::transfers::{Direction, EndReason};
use cpb::status::Status;
use cpb_application_protocols::{
    Cause, CodeMeans, ErrorCode, Execution, LogCause, Notifications, ObjectResult, OfferAnswer, Refusal, RequestMode,
    TransferReceipt,
};

/// `CPB_REQUEST_MODE_NOT_TOLD`.
pub(crate) const REQUEST_MODE_NOT_TOLD: u32 = 0;

/// The enumeration, its values with their texts, and what the values stand for.
macro_rules! statuses {
    ($($(#[$doc:meta])* $variant:ident = $value:literal, $text:literal $(, $refusal:path)?;)*) => {
        /// `cpb_protocols_status`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ProtocolsStatus {
            $($(#[$doc])* $variant,)*
        }

        impl ProtocolsStatus {
            /// Every value, in the order of the header.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The value in the header.
            #[must_use]
            pub const fn value(self) -> u32 {
                match self {
                    $(Self::$variant => $value,)*
                }
            }

            /// A short message for people.
            #[must_use]
            pub const fn text(self) -> &'static CStr {
                match self {
                    $(Self::$variant => $text,)*
                }
            }

            /// The refusal it stands for, if it is one of the protocols.
            fn refusal(self) -> Option<Refusal> {
                $($(if self == Self::$variant {
                    return Some($refusal);
                })?)*
                None
            }

            /// The status for a refusal.
            fn of_refusal(refusal: Refusal) -> Self {
                match refusal {
                    $($($refusal => Self::$variant,)?)*
                    Refusal::LogicalDevice(_) => Self::CoreRefused,
                }
            }
        }
    };
}

statuses! {
    /// `CPB_PROTOCOLS_STATUS_OK`.
    Ok = 0, c"Done.";
    /// `CPB_PROTOCOLS_STATUS_EMPTY`.
    Empty = 1, c"There is nothing to give now.";
    /// `CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT`.
    InvalidArgument = 2, c"An argument has a value the call does not take.", Refusal::InvalidArgument;
    /// `CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL`.
    MemoryTooSmall = 3, c"The memory is too small.";
    /// `CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY`.
    MisalignedMemory = 4, c"The memory is not aligned.";
    /// `CPB_PROTOCOLS_STATUS_WRONG_STATE`.
    WrongState = 5, c"The protocols were wiped.";
    /// `CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL`.
    BufferTooSmall = 6, c"The buffer is too small.";
    /// `CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL`.
    UnknownProtocol = 7, c"The application protocol is not defined for this call.", Refusal::UnknownProtocol;
    /// `CPB_PROTOCOLS_STATUS_INVALID_DEFINITION`.
    InvalidDefinition = 8, c"The definition of the protocol is not valid.", Refusal::InvalidDefinition;
    /// `CPB_PROTOCOLS_STATUS_TOO_LONG`.
    TooLong = 9, c"The message is too long.", Refusal::TooLong;
    /// `CPB_PROTOCOLS_STATUS_NO_ROOM`.
    NoRoom = 10, c"Every place for it is taken.", Refusal::NoRoom;
    /// `CPB_PROTOCOLS_STATUS_NOT_HELD`.
    NotHeld = 11, c"Nothing of this name is held.", Refusal::NotHeld;
    /// `CPB_PROTOCOLS_STATUS_STILL_SENDING`.
    StillSending = 12, c"The last copy is still being sent.", Refusal::StillSending;
    /// `CPB_PROTOCOLS_STATUS_ALREADY_DECIDED`.
    AlreadyDecided = 13, c"The exchange has its outcome already.", Refusal::AlreadyDecided;
    /// `CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE`.
    SessionBeganBefore = 14, c"A new session is needed: the protocols were made during this one.",
        Refusal::SessionBeganBefore;
    /// `CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED`.
    ExchangeNumbersUsed = 15, c"A new session is needed: every exchange number is used.",
        Refusal::ExchangeNumbersUsed;
    /// `CPB_PROTOCOLS_STATUS_NOT_READY`.
    NotReady = 16, c"There is no group state certificate in this session yet.", Refusal::NotReady;
    /// `CPB_PROTOCOLS_STATUS_NO_PEER_SESSION`.
    NoPeerSession = 17, c"There is no pipe to a session of the other device.", Refusal::NoPeerSession;
    /// `CPB_PROTOCOLS_STATUS_SUSPENDED`.
    Suspended = 18, c"This device is suspended.", Refusal::Suspended;
    /// `CPB_PROTOCOLS_STATUS_PEER_SUSPENDED`.
    PeerSuspended = 19, c"The other device is suspended.", Refusal::PeerSuspended;
    /// `CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED`.
    PeerKeyRevoked = 20, c"The key of the other device is revoked.", Refusal::PeerKeyRevoked;
    /// `CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED`.
    PeerKeyCopied = 21, c"The key of the other device is copied.", Refusal::PeerKeyCopied;
    /// `CPB_PROTOCOLS_STATUS_NOT_PERMITTED`.
    NotPermitted = 22, c"There is no permission to send to the other device.", Refusal::NotPermitted;
    /// `CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED`.
    ResponseNotPermitted = 23, c"There is no permission for the other device to answer.",
        Refusal::ResponseNotPermitted;
    /// `CPB_PROTOCOLS_STATUS_CORE_BUSY`.
    CoreBusy = 24, c"The core has no room for a transfer.", Refusal::LogicalDeviceBusy;
    /// `CPB_PROTOCOLS_STATUS_CORE_REFUSED`.
    CoreRefused = 25, c"The core refused.";
    /// `CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT`.
    SuiteNotBuilt = 26, c"The library was built without the cipher suite of the group.", Refusal::SuiteNotBuilt;
    /// `CPB_PROTOCOLS_STATUS_NOT_HOST`.
    NotHost = 27, c"The other device is not the host of the group.", Refusal::NotHost;
}

impl ProtocolsStatus {
    /// The status with this value of the header.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.iter().copied().find(|status| status.value() == value)
    }

    /// Whether the same call can succeed later without a change by a person or in the program.
    #[must_use]
    pub fn may_pass(self) -> bool {
        self == Self::Empty || self.refusal().is_some_and(Refusal::may_pass)
    }
}

/// Why a call did not do what it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Found by this crate.
    Status(ProtocolsStatus),
    /// Found by the protocols or by the core.
    Refusal(Refusal),
}

impl Failure {
    /// An argument that the call does not take.
    pub(crate) const ARGUMENT: Self = Self::Status(ProtocolsStatus::InvalidArgument);
    /// There is nothing to give.
    pub(crate) const EMPTY: Self = Self::Status(ProtocolsStatus::Empty);

    pub(crate) fn status(self) -> ProtocolsStatus {
        match self {
            Self::Status(status) => status,
            Self::Refusal(refusal) => ProtocolsStatus::of_refusal(refusal),
        }
    }

    /// The status with which the core refused.
    pub(crate) const fn core_status(self) -> Option<Status> {
        match self {
            Self::Refusal(Refusal::LogicalDevice(status)) => Some(status),
            _ => None,
        }
    }
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Self::Refusal(refusal)
    }
}

/// `cpb_request_mode`.
pub(crate) const fn request_mode(mode: RequestMode) -> u32 {
    match mode {
        RequestMode::Idempotent => 1,
        RequestMode::AtMostOnce => 2,
    }
}

/// The mode of a `cpb_request_mode`; `None` for `CPB_REQUEST_MODE_NOT_TOLD` and any other value.
pub(crate) fn request_mode_of(value: u32) -> Option<RequestMode> {
    [RequestMode::Idempotent, RequestMode::AtMostOnce].into_iter().find(|mode| request_mode(*mode) == value)
}

/// The notifications a `cpb_notifications_taken` names, `longest` packets long.
pub(crate) fn notifications_of(value: u32, longest: impl FnOnce() -> u32) -> Option<Notifications> {
    match value {
        0 => Some(Notifications::NotTaken),
        1 => Some(Notifications::Every { longest: longest() }),
        2 => Some(Notifications::OnceEach { longest: longest() }),
        _ => None,
    }
}

/// `cpb_request_execution`.
pub(crate) const fn execution(execution: Execution) -> u32 {
    match execution {
        Execution::NotExecuted => 1,
        Execution::PossiblyExecuted => 2,
        Execution::Executed => 3,
    }
}

/// `cpb_transfer_receipt`.
pub(crate) const fn receipt(receipt: TransferReceipt) -> u32 {
    match receipt {
        TransferReceipt::Complete => 1,
        TransferReceipt::Incomplete => 2,
        TransferReceipt::Unknown => 3,
    }
}

/// `cpb_exchange_cause_kind`; 0 is `CPB_EXCHANGE_CAUSE_NONE`.
pub(crate) const fn cause_kind(cause: Option<Cause>) -> u32 {
    match cause {
        None => 0,
        Some(Cause::RequestCut(_)) => 1,
        Some(Cause::ResponseCut(_)) => 2,
        Some(Cause::RequestRefused(_)) => 3,
        Some(Cause::TransfersRestarted) => 4,
        Some(Cause::PeerRestarted) => 5,
        Some(Cause::PeerKeyRevoked) => 6,
        Some(Cause::PeerKeyCopied) => 7,
        Some(Cause::PeerSuspended) => 8,
        Some(Cause::Suspended) => 9,
        Some(Cause::Stopped) => 10,
    }
}

/// The `cpb_object_offer_answer` with this value.
pub(crate) fn offer_answer_of(value: u32) -> Option<OfferAnswer> {
    OfferAnswer::ALL.into_iter().find(|answer| u32::from(answer.value()) == value)
}

/// The `cpb_object_result` with this value.
pub(crate) fn object_result_of(value: u32) -> Option<ObjectResult> {
    ObjectResult::ALL.into_iter().find(|result| u32::from(result.value()) == value)
}

/// `cpb_code_means`.
pub(crate) const fn code_means(means: CodeMeans) -> u32 {
    match means {
        CodeMeans::Conveyed => 1,
        CodeMeans::Obtained => 2,
    }
}

/// The transfer direction with this value of `cpb_transfer_direction`.
pub(crate) fn direction_of(value: u32) -> Option<Direction> {
    [Direction::Outgoing, Direction::Incoming].into_iter().find(|direction| direction.value() == value)
}

/// The reason with this value of `cpb_code_close_reason`.
pub(crate) fn close_reason_of(value: u32) -> Option<CodeCloseReason> {
    CodeCloseReason::ALL.into_iter().find(|reason| reason.value() == value)
}

/// The reason with this value of `cpb_transfer_end_reason`.
pub(crate) fn end_reason_of(value: u32) -> Option<EndReason> {
    [
        EndReason::GroupStateChanged,
        EndReason::SessionEnded,
        EndReason::PeerRestarted,
        EndReason::PeerKeyCopied,
        EndReason::Forgotten,
        EndReason::PeerKeyRevoked,
    ]
    .into_iter()
    .find(|reason| reason.value() == value)
}

/// The causes of `cpb_protocols_log_cause`, in the order of the header, which begins at 1.
pub(crate) const LOG_CAUSES: [LogCause; 38] = [
    LogCause::UnreadableMessage,
    LogCause::UnreadableRequest,
    LogCause::ProtocolNotTaken,
    LogCause::CannotAnswer,
    LogCause::AlreadyExecuting,
    LogCause::ResponseStillSending,
    LogCause::NoRoomForSource,
    LogCause::SessionBeganBefore,
    LogCause::NoRoomForAnswer,
    LogCause::ModeNotTold,
    LogCause::RequestTooLong,
    LogCause::NoRoomForRequest,
    LogCause::PacketNotFull,
    LogCause::MalformedBody,
    LogCause::DescriptionTooLong,
    LogCause::ResponseTooLong,
    LogCause::ResponseNotKept,
    LogCause::OldRequest,
    LogCause::AnsweredWithError,
    LogCause::NoSuchExchange,
    LogCause::ResponseNotUnderstood,
    LogCause::NotificationNotTaken,
    LogCause::NotificationTooLong,
    LogCause::NotificationTakenBefore,
    LogCause::MessageGivenUp,
    LogCause::NoRoomForMessage,
    LogCause::NotSent,
    LogCause::TransferNotForgotten,
    LogCause::OperationNotSupported,
    LogCause::MalformedApplicationData,
    LogCause::NotHost,
    LogCause::MembershipNotAllowed,
    LogCause::CodeUndecided,
    LogCause::CodeOpenAlready,
    LogCause::NoRoomForCode,
    LogCause::CodeNotOpened,
    LogCause::RecordNotStored,
    LogCause::SuspensionNotChanged,
];

/// The first value of `cpb_protocols_log_cause`.
const FIRST_LOG_CAUSE: u32 = 1;

/// `cpb_protocols_log_cause`.
pub(crate) fn log_cause(cause: LogCause) -> u32 {
    (FIRST_LOG_CAUSE..).zip(LOG_CAUSES).find(|(_, listed)| *listed == cause).map_or(0, |(value, _)| value)
}

/// The cause with this value.
pub(crate) fn log_cause_of(value: u32) -> Option<LogCause> {
    (FIRST_LOG_CAUSE..).zip(LOG_CAUSES).find(|(listed, _)| *listed == value).map(|(_, cause)| cause)
}

/// The name of an error code as the static text of the header.
pub(crate) const fn error_name(code: ErrorCode) -> &'static CStr {
    match code {
        ErrorCode::MALFORMED_REQUEST => c"malformed_request",
        ErrorCode::NOT_SUPPORTED => c"not_supported",
        ErrorCode::NOT_ALLOWED => c"not_allowed",
        ErrorCode::REQUEST_TOO_LONG => c"request_too_long",
        ErrorCode::BUSY => c"busy",
        ErrorCode::RESPONSE_TOO_LONG => c"response_too_long",
        ErrorCode::EXECUTION_FAILED => c"execution_failed",
        ErrorCode::RESPONSE_NOT_KEPT => c"response_not_kept",
        ErrorCode::OUTCOME_UNKNOWN => c"outcome_unknown",
        code if code.is_protocol_specific() => c"protocol-specific",
        _ => c"unassigned",
    }
}
