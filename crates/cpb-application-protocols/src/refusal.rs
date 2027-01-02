// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Why a call did nothing, and what is known of an exchange without a response.

use cpb::device::transfers::EndReason;
use cpb::status::Status;

/// Why a call was refused; it then changed nothing and sent nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The application protocol is not defined, or is not one the call is for.
    UnknownProtocol,
    /// The definition of the protocol breaks the specification or does not fit in the memory.
    InvalidDefinition,
    /// An argument has a value that the call does not take.
    InvalidArgument,
    /// The message is longer than the memory given for it, or than the protocol allows.
    TooLong,
    /// Every place for it is taken; a place becomes free when an exchange or a message ends.
    NoRoom,
    /// The logical device holds no exchange, request or notification of this name.
    NotHeld,
    /// The last copy of the message is still being sent.
    StillSending,
    /// The exchange has its outcome already.
    AlreadyDecided,
    /// The protocols were made in a session that was already running, whose exchange numbers they do
    /// not know: a new session of the logical device is needed first.
    SessionBeganBefore,
    /// Every exchange number of the session is used: a new session of the logical device is needed
    /// first (`application-protocols.md` 3.3).
    ExchangeNumbersUsed,
    /// The logical device has no group state certificate of this session yet.
    NotReady,
    /// There is no pipe to a session of the other device. The logical device holds no session of a
    /// device with which the group state permits transfers in neither direction, so this is the
    /// answer for such a device too.
    NoPeerSession,
    /// This device is suspended.
    Suspended,
    /// The other device is suspended, and so cannot answer.
    PeerSuspended,
    /// The key of the other device is revoked.
    PeerKeyRevoked,
    /// The key of the other device is known to be copied.
    PeerKeyCopied,
    /// The group state does not permit transfers to the other device.
    NotPermitted,
    /// The group state does not permit transfers from the other device, which therefore cannot
    /// answer.
    ResponseNotPermitted,
    /// The logical device has no room now for one more transfer.
    LogicalDeviceBusy,
    /// This build of the library does not have the cipher suite of the group.
    SuiteNotBuilt,
    /// The other device is not the host of the group state that this device holds.
    NotHost,
    /// The logical device refused with this status.
    LogicalDevice(Status),
}

impl Refusal {
    /// The refusal that a status of the logical device means.
    pub(crate) const fn of_status(status: Status) -> Self {
        match status {
            Status::NotReady => Self::NotReady,
            Status::NoPeerSession => Self::NoPeerSession,
            Status::Suspended => Self::Suspended,
            Status::PeerKeyRevoked => Self::PeerKeyRevoked,
            Status::PeerKeyCopied => Self::PeerKeyCopied,
            Status::NotPermitted => Self::NotPermitted,
            Status::Capacity => Self::LogicalDeviceBusy,
            status => Self::LogicalDevice(status),
        }
    }

    /// Whether the same call can succeed later without a change by a person or in the program. A table
    /// of definitions or exceptions gets no room by itself: there, [`Self::NoRoom`] lasts.
    #[must_use]
    pub const fn may_pass(self) -> bool {
        matches!(
            self,
            Self::NoRoom
                | Self::StillSending
                | Self::NotReady
                | Self::NoPeerSession
                | Self::Suspended
                | Self::PeerSuspended
                // Until a later group state no longer revokes the key.
                | Self::PeerKeyRevoked
                | Self::LogicalDeviceBusy
                // The logical device has begun a new session, whose transfer numbers begin again.
                | Self::LogicalDevice(Status::NumberExhausted)
        )
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            Self::UnknownProtocol => "the application protocol is not defined for this call",
            Self::InvalidDefinition => "the definition of the protocol is not valid",
            Self::InvalidArgument => "an argument has a value the call does not take",
            Self::TooLong => "the message is too long",
            Self::NoRoom => "every place for it is taken",
            Self::NotHeld => "nothing of this name is held",
            Self::StillSending => "the last copy is still being sent",
            Self::AlreadyDecided => "the exchange has its outcome already",
            Self::SessionBeganBefore => "a new session is needed: the protocols were made during this one",
            Self::ExchangeNumbersUsed => "a new session is needed: every exchange number is used",
            Self::NotReady => "there is no group state certificate in this session yet",
            Self::NoPeerSession => "there is no pipe to a session of the other device",
            Self::Suspended => "this device is suspended",
            Self::PeerSuspended => "the other device is suspended",
            Self::PeerKeyRevoked => "the key of the other device is revoked",
            Self::PeerKeyCopied => "the key of the other device is copied",
            Self::NotPermitted => "there is no permission to send to the other device",
            Self::ResponseNotPermitted => "there is no permission for the other device to answer",
            Self::LogicalDeviceBusy => "the logical device has no room for a transfer",
            Self::SuiteNotBuilt => "the library was built without the cipher suite of the group",
            Self::NotHost => "the other device is not the host of the group",
            Self::LogicalDevice(status) => return write!(formatter, "the logical device refused: {}", status.name()),
        };
        formatter.write_str(text)
    }
}

impl core::error::Error for Refusal {}

/// What the logical device reported while an exchange waited for its response: the last such report
/// (`application-protocols.md` 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The transfer of a copy of the request ended before its last packet.
    RequestCut(EndReason),
    /// The transfer of the response ended before its last packet.
    ResponseCut(EndReason),
    /// The logical device refused a packet of the request.
    RequestRefused(Status),
    /// A new session of this device, or a new group state, ended the transfers that were open.
    TransfersRestarted,
    /// The other device began a new session.
    PeerRestarted,
    /// The key of the other device was revoked.
    PeerKeyRevoked,
    /// The key of the other device was found to be copied.
    PeerKeyCopied,
    /// The other device was suspended.
    PeerSuspended,
    /// This device was suspended.
    Suspended,
    /// The logical device stopped.
    Stopped,
}

impl core::fmt::Display for Cause {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::RequestCut(reason) => {
                return write!(formatter, "the transfer of the request ended: {reason:?}");
            }
            Self::ResponseCut(reason) => {
                return write!(formatter, "the transfer of the response ended: {reason:?}");
            }
            Self::RequestRefused(status) => {
                return write!(formatter, "the logical device refused a packet of the request: {}", status.name());
            }
            Self::TransfersRestarted => "a new session or group state ended the open transfers",
            Self::PeerRestarted => "the other device began a new session",
            Self::PeerKeyRevoked => "the key of the other device was revoked",
            Self::PeerKeyCopied => "the key of the other device was found to be copied",
            Self::PeerSuspended => "the other device was suspended",
            Self::Suspended => "this device was suspended",
            Self::Stopped => "the logical device stopped",
        })
    }
}
