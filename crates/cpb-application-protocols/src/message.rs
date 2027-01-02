// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The messages of Request and Response, version 1 (`application-protocols.md` 3.1 and 3.9), read
//! from the payload of data packet 1 and written into a buffer.

use cpb::codec::MAX_PAYLOAD_LENGTH;

/// `exchange_header_length`: bytes of `kind` and `exchange`, with which every message begins.
pub const EXCHANGE_HEADER_LENGTH: usize = 9;
/// `request_header_length`: bytes of a request before its body.
pub const REQUEST_HEADER_LENGTH: usize = 17;
/// Bytes of an error before its diagnostic: the header of every message and the code.
const ERROR_HEADER_LENGTH: usize = EXCHANGE_HEADER_LENGTH + size_of::<u16>();
/// `max_exchange_number`: the greatest exchange number of a session.
pub const MAX_EXCHANGE_NUMBER: u32 = u32::MAX;
/// `max_diagnostic_length`: the longest diagnostic of an error, in bytes.
pub const MAX_DIAGNOSTIC_LENGTH: usize = 255;
/// The least `max_response_length` a request states.
pub(crate) const MIN_RESPONSE_LENGTH: u32 = 1;

/// `ExchangeMessageKind`: request.
const KIND_REQUEST: u8 = 0x01;
/// `ExchangeMessageKind`: response.
const KIND_RESPONSE: u8 = 0x02;
/// `ExchangeMessageKind`: error.
const KIND_ERROR: u8 = 0x03;
/// `ExchangeMessageKind`: notification.
const KIND_NOTIFICATION: u8 = 0x04;

/// `ExchangeId`: the identifier of an exchange or of a notification, unique for the device that
/// made it (`application-protocols.md` 3.3). It is compared as a pair, the boot count first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId {
    /// The boot count of the device that made it, at the first copy.
    pub boot_count: u32,
    /// The number of the exchange in that session.
    pub exchange_number: u32,
}

/// Whether the request that an error answers was executed (`application-protocols.md` 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Execution {
    /// It was not executed.
    NotExecuted,
    /// It may have been executed.
    PossiblyExecuted,
    /// It was executed.
    Executed,
}

/// `ExchangeErrorCode`: the code of an error; every value can arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(u16);

impl ErrorCode {
    /// The message or its body does not follow the specification of the protocol.
    pub const MALFORMED_REQUEST: Self = Self(0x0001);
    /// The responder implements the protocol but not this request.
    pub const NOT_SUPPORTED: Self = Self(0x0002);
    /// The application of the responder does not allow this request to this requester.
    pub const NOT_ALLOWED: Self = Self(0x0003);
    /// The request is longer than the responder takes.
    pub const REQUEST_TOO_LONG: Self = Self(0x0004);
    /// The responder has no room to execute the request now.
    pub const BUSY: Self = Self(0x0005);
    /// The response does not fit in `max_response_length`.
    pub const RESPONSE_TOO_LONG: Self = Self(0x0006);
    /// The responder began to execute the request and could not finish.
    pub const EXECUTION_FAILED: Self = Self(0x0007);
    /// The request was executed earlier and its response is no longer kept.
    pub const RESPONSE_NOT_KEPT: Self = Self(0x0008);
    /// The responder does not know whether it executed the request.
    pub const OUTCOME_UNKNOWN: Self = Self(0x0009);
    /// The first code that the specification of a protocol may assign.
    pub const PROTOCOL_SPECIFIC_FIRST: Self = Self(0x8000);

    /// The code with this value.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Its value.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Whether the specification of a protocol assigns it.
    #[must_use]
    pub const fn is_protocol_specific(self) -> bool {
        self.0 >= Self::PROTOCOL_SPECIFIC_FIRST.0
    }

    /// Whether this version of Request and Response assigns it or leaves it to the specification of a
    /// protocol (`application-protocols.md` 10.2). Only such a code is sent.
    #[must_use]
    pub const fn is_assigned(self) -> bool {
        let is_of_the_form = self.0 >= Self::MALFORMED_REQUEST.0 && self.0 <= Self::OUTCOME_UNKNOWN.0;
        is_of_the_form || self.is_protocol_specific()
    }

    /// Whether the request was executed, as far as the code alone says it. A requester that sent only
    /// one copy knows more of [`Self::OUTCOME_UNKNOWN`]: that copy was not executed.
    #[must_use]
    pub const fn execution(self) -> Execution {
        match self {
            Self::MALFORMED_REQUEST | Self::NOT_SUPPORTED | Self::NOT_ALLOWED | Self::REQUEST_TOO_LONG | Self::BUSY => {
                Execution::NotExecuted
            }
            Self::RESPONSE_NOT_KEPT => Execution::Executed,
            _ => Execution::PossiblyExecuted,
        }
    }

    /// Its name in the specification; the values it does not assign have a common one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MALFORMED_REQUEST => "malformed_request",
            Self::NOT_SUPPORTED => "not_supported",
            Self::NOT_ALLOWED => "not_allowed",
            Self::REQUEST_TOO_LONG => "request_too_long",
            Self::BUSY => "busy",
            Self::RESPONSE_TOO_LONG => "response_too_long",
            Self::EXECUTION_FAILED => "execution_failed",
            Self::RESPONSE_NOT_KEPT => "response_not_kept",
            Self::OUTCOME_UNKNOWN => "outcome_unknown",
            code if code.is_protocol_specific() => "protocol-specific",
            _ => "unassigned",
        }
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{} (0x{:04x})", self.name(), self.0)
    }
}

/// The fields of a request before its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestHeader {
    /// The identifier of the exchange.
    pub(crate) exchange: ExchangeId,
    /// The boot count of the responder at the first copy.
    pub(crate) responder_boot_count: u32,
    /// The most data packets the requester takes in the response.
    pub(crate) max_response_length: u32,
}

/// What the payload of data packet 1 of a message says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstPacket<'a> {
    /// A request, with the part of its body in packet 1.
    Request { header: RequestHeader, body: &'a [u8] },
    /// A request that is shorter than its header.
    ShortRequest { exchange: ExchangeId },
    /// A response, with the part of its body in packet 1.
    Response { exchange: ExchangeId, body: &'a [u8] },
    /// An error, whose diagnostic is not checked yet.
    Error { exchange: ExchangeId, code: ErrorCode, diagnostic: &'a [u8] },
    /// An error without a whole code.
    ShortError { exchange: ExchangeId },
    /// A notification, with the part of its body in packet 1.
    Notification { exchange: ExchangeId, body: &'a [u8] },
}

impl FirstPacket<'_> {
    /// The exchange that the message names.
    pub(crate) const fn exchange(self) -> ExchangeId {
        match self {
            Self::Request { header, .. } => header.exchange,
            Self::ShortRequest { exchange }
            | Self::Response { exchange, .. }
            | Self::Error { exchange, .. }
            | Self::ShortError { exchange }
            | Self::Notification { exchange, .. } => exchange,
        }
    }

    /// The message is a response or an error.
    pub(crate) const fn is_answer(self) -> bool {
        matches!(self, Self::Response { .. } | Self::Error { .. } | Self::ShortError { .. })
    }
}

/// Reads fields in network byte order. A read either takes the bytes asked for or gives `None`:
/// nothing is read past the end, whatever length a message states (`application-protocols.md` 9.5).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `bytes`.
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The bytes not read yet.
    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Exactly `length` bytes.
    pub(crate) fn bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(length)?;
        self.rest = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    /// A `uint8`.
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    /// A `uint16`.
    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    /// A `uint32`.
    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// A `uint64`.
    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// An `ExchangeId`.
    pub(crate) fn exchange(&mut self) -> Option<ExchangeId> {
        Some(ExchangeId { boot_count: self.u32()?, exchange_number: self.u32()? })
    }
}

/// Writes fields in network byte order into a buffer; what does not fit gives `None`.
#[derive(Debug)]
pub(crate) struct Writer<'b> {
    buffer: &'b mut [u8],
    written: usize,
}

impl<'b> Writer<'b> {
    /// A writer that fills `buffer` from its start.
    pub(crate) const fn new(buffer: &'b mut [u8]) -> Self {
        Self { buffer, written: 0 }
    }

    /// A writer for a message of `length` bytes and the length of `rest`; `None` if `buffer` has no room
    /// for it, which then keeps every byte it has.
    fn for_message(buffer: &'b mut [u8], length: usize, rest: &[u8]) -> Option<Self> {
        (length.checked_add(rest.len())? <= buffer.len()).then_some(Self { buffer, written: 0 })
    }

    /// The bytes written.
    pub(crate) const fn written(&self) -> usize {
        self.written
    }

    /// Writes `bytes`.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.written.checked_add(bytes.len())?;
        self.buffer.get_mut(self.written..end)?.copy_from_slice(bytes);
        self.written = end;
        Some(())
    }

    /// Writes a `uint64`.
    pub(crate) fn u64(&mut self, value: u64) -> Option<()> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a `uint32`.
    pub(crate) fn u32(&mut self, value: u32) -> Option<()> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a `uint16`.
    pub(crate) fn u16(&mut self, value: u16) -> Option<()> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a `uint8`.
    pub(crate) fn u8(&mut self, value: u8) -> Option<()> {
        self.bytes(&[value])
    }

    fn header(&mut self, kind: u8, exchange: ExchangeId) -> Option<()> {
        self.u8(kind)?;
        self.u32(exchange.boot_count)?;
        self.u32(exchange.exchange_number)
    }
}

/// The header of a message whose body is written field by field.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MessageHeader {
    kind: u8,
    exchange: ExchangeId,
}

impl MessageHeader {
    pub(crate) const fn response(exchange: ExchangeId) -> Self {
        Self { kind: KIND_RESPONSE, exchange }
    }

    pub(crate) const fn notification(exchange: ExchangeId) -> Self {
        Self { kind: KIND_NOTIFICATION, exchange }
    }

    pub(crate) fn write(self, writer: &mut Writer<'_>) -> Option<()> {
        writer.header(self.kind, self.exchange)
    }
}

/// Reads the payload of packet 1 of a message; `None` if it is shorter than
/// [`EXCHANGE_HEADER_LENGTH`] or of a kind that is not assigned (`application-protocols.md` 3.2).
pub(crate) fn read_first_packet(payload: &[u8]) -> Option<FirstPacket<'_>> {
    let mut reader = Reader::new(payload);
    let kind = reader.u8()?;
    let exchange = reader.exchange()?;
    match kind {
        KIND_REQUEST => Some(read_request(exchange, reader).unwrap_or(FirstPacket::ShortRequest { exchange })),
        KIND_RESPONSE => Some(FirstPacket::Response { exchange, body: reader.rest() }),
        KIND_ERROR => Some(match reader.u16() {
            Some(code) => FirstPacket::Error { exchange, code: ErrorCode::new(code), diagnostic: reader.rest() },
            None => FirstPacket::ShortError { exchange },
        }),
        KIND_NOTIFICATION => Some(FirstPacket::Notification { exchange, body: reader.rest() }),
        _ => None,
    }
}

fn read_request(exchange: ExchangeId, mut reader: Reader<'_>) -> Option<FirstPacket<'_>> {
    let header = RequestHeader { exchange, responder_boot_count: reader.u32()?, max_response_length: reader.u32()? };
    Some(FirstPacket::Request { header, body: reader.rest() })
}

/// The diagnostic of an error, empty if it is one that a requester ignores: longer than
/// [`MAX_DIAGNOSTIC_LENGTH`] or not UTF-8 (`application-protocols.md` 3.9).
pub(crate) fn usable_diagnostic(diagnostic: &[u8]) -> &str {
    if diagnostic.len() > MAX_DIAGNOSTIC_LENGTH {
        return "";
    }
    core::str::from_utf8(diagnostic).unwrap_or("")
}

/// The longest start of `text` that an error can carry, cut between two characters.
pub(crate) fn cut_diagnostic(text: &str) -> &str {
    (0..=text.len().min(MAX_DIAGNOSTIC_LENGTH)).rev().find_map(|end| text.get(..end)).unwrap_or("")
}

/// Writes a request with the parts of `body` into `buffer`; its length, or `None` if it does not fit.
pub(crate) fn write_request(buffer: &mut [u8], header: &RequestHeader, body: [&[u8]; 2]) -> Option<usize> {
    let [body, rest] = body;
    let mut writer = Writer::for_message(buffer, REQUEST_HEADER_LENGTH.checked_add(rest.len())?, body)?;
    writer.header(KIND_REQUEST, header.exchange)?;
    writer.u32(header.responder_boot_count)?;
    writer.u32(header.max_response_length)?;
    writer.bytes(body)?;
    writer.bytes(rest)?;
    Some(writer.written())
}

/// Writes a response with `body`; its length, or `None` if it does not fit.
pub(crate) fn write_response(buffer: &mut [u8], exchange: ExchangeId, body: &[u8]) -> Option<usize> {
    let mut writer = Writer::for_message(buffer, EXCHANGE_HEADER_LENGTH, body)?;
    writer.header(KIND_RESPONSE, exchange)?;
    writer.bytes(body)?;
    Some(writer.written())
}

/// Writes a notification with `body`; its length, or `None` if it does not fit.
pub(crate) fn write_notification(buffer: &mut [u8], exchange: ExchangeId, body: &[u8]) -> Option<usize> {
    let mut writer = Writer::for_message(buffer, EXCHANGE_HEADER_LENGTH, body)?;
    writer.header(KIND_NOTIFICATION, exchange)?;
    writer.bytes(body)?;
    Some(writer.written())
}

/// Writes an error, with its diagnostic cut to what one can carry; its length, or `None` if it does
/// not fit.
pub(crate) fn write_error(buffer: &mut [u8], exchange: ExchangeId, code: ErrorCode, diagnostic: &str) -> Option<usize> {
    let diagnostic = cut_diagnostic(diagnostic).as_bytes();
    let mut writer = Writer::for_message(buffer, ERROR_HEADER_LENGTH, diagnostic)?;
    writer.header(KIND_ERROR, exchange)?;
    writer.u16(code.value())?;
    writer.bytes(diagnostic)?;
    Some(writer.written())
}

/// The number of data packets of a message of `length` bytes: at least one, and every packet but the
/// last is full (`application-protocols.md` 3.2).
pub(crate) fn packets_of(length: usize) -> u32 {
    u32::try_from(length.div_ceil(MAX_PAYLOAD_LENGTH).max(1)).unwrap_or(u32::MAX)
}

/// Where the payload of packet `packet_number` begins in its message; `None` for packet number 0 or
/// past the address space.
pub(crate) fn offset_of(packet_number: u32) -> Option<usize> {
    usize::try_from(packet_number.checked_sub(1)?).ok()?.checked_mul(MAX_PAYLOAD_LENGTH)
}
