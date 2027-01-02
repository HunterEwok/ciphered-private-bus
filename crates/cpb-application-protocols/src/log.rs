// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Log records: what was discarded or refused, and why. A record holds no part of a message.

use cpb::device::log::KeyReference;
use cpb::status::Status;

use crate::message::{ErrorCode, ExchangeId};

/// What a log record tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogCause {
    /// A message shorter than its header, or of a kind that is not assigned, was discarded.
    UnreadableMessage,
    /// A request shorter than its header, or that takes no response, was discarded.
    UnreadableRequest,
    /// A request or notification was discarded: this device does not take the protocol from the
    /// sender.
    ProtocolNotTaken,
    /// A request was discarded: this device cannot send to the requester.
    CannotAnswer,
    /// A copy of a request that is being executed was discarded.
    AlreadyExecuting,
    /// A copy of a request was discarded: its response is still being sent.
    ResponseStillSending,
    /// A request was discarded: there is no room to remember its device and protocol.
    NoRoomForSource,
    /// A request was discarded: the protocols were made during the session of the logical device, and
    /// do not know what was executed before.
    SessionBeganBefore,
    /// There was no room to send the answer.
    NoRoomForAnswer,
    /// The mode of the request cannot be told from its body.
    ModeNotTold,
    /// The request is longer than this device takes.
    RequestTooLong,
    /// There is no room to execute the request.
    NoRoomForRequest,
    /// A data packet other than the last is not full.
    PacketNotFull,
    /// The body does not follow the specification of the protocol.
    MalformedBody,
    /// The request is for an operation that this version of the protocol does not have.
    OperationNotSupported,
    /// The description of this device is longer than [`crate::Limits::longest_message_sent`], or its
    /// list of protocols is longer than a description can hold.
    DescriptionTooLong,
    /// The response is longer than the requester takes.
    ResponseTooLong,
    /// The response of a request that was executed is no longer kept.
    ResponseNotKept,
    /// The exchange identifier is old, or the request belongs to an earlier session.
    OldRequest,
    /// The application answered a request with an error.
    AnsweredWithError,
    /// A response or an error was discarded: no exchange waits for it.
    NoSuchExchange,
    /// The answer to a request was not understood.
    ResponseNotUnderstood,
    /// A notification was discarded: this device takes none in this protocol.
    NotificationNotTaken,
    /// A notification was discarded: it is longer than this device takes.
    NotificationTooLong,
    /// A notification was discarded: it has been taken before, or is older than those remembered.
    NotificationTakenBefore,
    /// A message was given up unfinished to make room for another.
    MessageGivenUp,
    /// A message was discarded: there was no room to put it together.
    NoRoomForMessage,
    /// An answer or a notification was not sent whole.
    NotSent,
    /// The logical device did not forget a transfer.
    TransferNotForgotten,
    /// The application data with the hash of the group state are malformed: they were made so on the
    /// host. The record names no device.
    MalformedApplicationData,
    /// A membership request came to a device that is not the host.
    NotHost,
    /// The application of the host does not allow the membership request to the requester.
    MembershipNotAllowed,
    /// An earlier code of the requester awaits the decision of the group owner, or an event of the logical device
    /// that tells how it ended is still to come.
    CodeUndecided,
    /// The code is open already: it was entered on the host, or another group member conveyed it.
    CodeOpenAlready,
    /// The host has no room for one more bootstrapping code, admission request or group member.
    NoRoomForCode,
    /// The logical device did not open a bootstrapping code, for the reason of the status.
    CodeNotOpened,
    /// The record of a group member was not stored, so its request to leave was not carried out.
    RecordNotStored,
    /// The logical device did not suspend a device that is leaving, or did not release one that stays, for
    /// the reason of the status.
    SuspensionNotChanged,
}

impl LogCause {
    /// The cause in words, which is also the diagnostic of an error in debug mode.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::UnreadableMessage => "message shorter than its header or of an unknown kind",
            Self::UnreadableRequest => "request shorter than its header or without room for a response",
            Self::ProtocolNotTaken => "protocol not taken from this device",
            Self::CannotAnswer => "no permission to answer or suspended",
            Self::AlreadyExecuting => "copy of a request that is being executed",
            Self::ResponseStillSending => "copy of a request whose response is being sent",
            Self::NoRoomForSource => "no room to remember the requester",
            Self::SessionBeganBefore => "requests executed earlier in this session are not known",
            Self::NoRoomForAnswer => "no room to send the answer",
            Self::ModeNotTold => "mode of the request cannot be told from its body",
            Self::RequestTooLong => "request longer than the longest taken",
            Self::NoRoomForRequest => "no room to execute the request now",
            Self::PacketNotFull => "data packet before the last is not full",
            Self::DescriptionTooLong => "no memory for the whole description",
            Self::MalformedBody => "body does not follow the specification of the protocol",
            Self::OperationNotSupported => "operation not supported",
            Self::ResponseTooLong => "response longer than the requester takes",
            Self::ResponseNotKept => "request executed earlier, response not kept",
            Self::OldRequest => "old exchange identifier or request of an earlier session",
            Self::AnsweredWithError => "application answered with an error",
            Self::NoSuchExchange => "no exchange waits for this answer",
            Self::ResponseNotUnderstood => "answer does not follow the specification",
            Self::NotificationNotTaken => "protocol without notifications",
            Self::NotificationTooLong => "notification longer than the longest taken",
            Self::NotificationTakenBefore => "notification taken before",
            Self::MessageGivenUp => "unfinished message given up for another",
            Self::NoRoomForMessage => "no room to put the message together",
            Self::NotSent => "message not sent whole",
            Self::TransferNotForgotten => "transfer not forgotten",
            Self::MalformedApplicationData => "application data of the group state are malformed",
            Self::NotHost => "this device is not the host",
            Self::MembershipNotAllowed => "membership request not allowed to this device",
            Self::CodeUndecided => "earlier code of this device not decided yet",
            Self::CodeOpenAlready => "code open already from elsewhere",
            Self::NoRoomForCode => "no room for one more bootstrapping code, admission request or group member",
            Self::CodeNotOpened => "bootstrapping code not opened",
            Self::RecordNotStored => "record of the group member not stored",
            Self::SuspensionNotChanged => "suspension of a group member not changed",
        }
    }
}

/// One log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// What happened.
    pub cause: LogCause,
    /// The other device.
    pub device: KeyReference,
    /// The application protocol.
    pub protocol: u16,
    /// The exchange or notification, once known.
    pub exchange: Option<ExchangeId>,
    /// The code of the error sent, if one was.
    pub code: Option<ErrorCode>,
    /// The status of the logical device behind it, if there is one.
    pub status: Option<Status>,
    /// The time of the call.
    pub time: u64,
    /// Records dropped since the one polled before, because the table was full.
    pub dropped_before: u32,
}

impl core::fmt::Display for LogRecord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}; protocol 0x{:04x}, device ", self.cause.text(), self.protocol)?;
        for byte in self.device.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        if let Some(exchange) = self.exchange {
            write!(formatter, ", exchange ({}, {})", exchange.boot_count, exchange.exchange_number)?;
        }
        if let Some(code) = self.code {
            write!(formatter, ", error {code}")?;
        }
        if let Some(status) = self.status {
            write!(formatter, ", {}", status.name())?;
        }
        write!(formatter, "; time {}", self.time)
    }
}

/// The records in the order they were made, in a table that starts again at its first entry.
#[derive(Debug, Default)]
pub(crate) struct LogQueue {
    first: usize,
    dropped: u32,
}

impl LogQueue {
    /// Adds `record`, in place of the oldest if the table is full.
    pub(crate) fn push(&mut self, table: &mut [Option<LogRecord>], record: LogRecord) {
        let held = table.iter().flatten().count();
        if held == table.len() {
            self.dropped = self.dropped.saturating_add(1);
            if let Some(oldest) = table.get_mut(self.first) {
                *oldest = Some(record);
                self.first = next_place(self.first, table.len());
            }
            return;
        }
        let place = self.first.saturating_add(held).checked_rem(table.len());
        if let Some(entry) = place.and_then(|place| table.get_mut(place)) {
            *entry = Some(record);
        }
    }

    /// Takes the oldest record.
    pub(crate) fn pop(&mut self, table: &mut [Option<LogRecord>]) -> Option<LogRecord> {
        let mut record = table.get_mut(self.first)?.take()?;
        self.first = next_place(self.first, table.len());
        record.dropped_before = core::mem::take(&mut self.dropped);
        Some(record)
    }
}

fn next_place(place: usize, places: usize) -> usize {
    place.saturating_add(1).checked_rem(places).unwrap_or(0)
}
