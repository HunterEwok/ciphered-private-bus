// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Object Transfer (`object-transfer.md`): its messages (3), what a source does (4) and the offers
//! that a recipient answers (3.1). [`crate::ObjectReading`] reads an object.

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::log::{KeyReference, MAX_HASH_LENGTH};

use crate::log::LogCause;
use crate::logical_device::LogicalDevice;
use crate::message::{
    EXCHANGE_HEADER_LENGTH, ErrorCode, ExchangeId, Execution, MessageHeader, Reader, Writer, write_error,
};
use crate::object_hash::ObjectHash;
use crate::protocols::{
    Form, Notifications, ONE_PACKET, ProtocolDefinition, RequestMode, RequestModes, RequestResponse,
};
use crate::refusal::Refusal;
use crate::slots::{Incoming, IncomingStage};
use crate::{ApplicationProtocols, RequestHandle};

/// The application protocol number of Object Transfer.
pub const OBJECT_TRANSFER: u16 = 0x0004;
/// `read_response_header_length`: bytes of the response to a `read` before its data.
pub const READ_RESPONSE_HEADER_LENGTH: usize = EXCHANGE_HEADER_LENGTH + size_of::<u64>();
/// The longest name and the longest media type of an offer, in bytes: the width of their length.
pub const MAX_OBJECT_TEXT_LENGTH: usize = 255;

/// `ObjectOperation`: offer.
const OPERATION_OFFER: u8 = 0x01;
/// `ObjectOperation`: read.
const OPERATION_READ: u8 = 0x02;
/// `ObjectOperation`: result.
const OPERATION_RESULT: u8 = 0x03;
/// Bytes of the longest `OfferRequestBody`, which is the longest body of a request.
const MAX_OFFER_LENGTH: usize = size_of::<u8>()
    + MAX_HASH_LENGTH
    + size_of::<u64>()
    + size_of::<u8>()
    + MAX_OBJECT_TEXT_LENGTH
    + size_of::<u8>()
    + MAX_OBJECT_TEXT_LENGTH;
/// Bytes of an `OfferResponseBody`.
const OFFER_RESPONSE_LENGTH: usize = size_of::<u8>();

impl ErrorCode {
    /// Object Transfer: the source does not hold the object, or does not give it to this device.
    pub const OBJECT_NOT_AVAILABLE: Self = Self::new(0x8001);
    /// Object Transfer: the offset is above the length of the object.
    pub const RANGE_NOT_SATISFIABLE: Self = Self::new(0x8002);
}

/// Whether a request of Object Transfer that was answered with `code` was executed
/// (`object-transfer.md` 3.4).
pub(crate) const fn execution(code: ErrorCode) -> Execution {
    match code {
        ErrorCode::OBJECT_NOT_AVAILABLE | ErrorCode::RANGE_NOT_SATISFIABLE => Execution::NotExecuted,
        code => code.execution(),
    }
}

impl ProtocolDefinition<'_> {
    /// Object Transfer. `answers` says whether the device takes offers, reads and results; it can send
    /// them in either case. `longest_response` is the most data packets of the response to a read that
    /// the device sends, 1 for a device that is only a source (`object-transfer.md` 7.3).
    #[must_use]
    pub const fn object_transfer(answers: bool, longest_response: u32) -> Self {
        Self {
            number: OBJECT_TRANSFER,
            private_name: "",
            form: Form::RequestResponse(RequestResponse {
                longest_request: if answers { ONE_PACKET } else { 0 },
                longest_response,
                modes: RequestModes::All(RequestMode::Idempotent),
                notifications: Notifications::NotTaken,
            }),
        }
    }
}

/// An object that a source offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectOffer<'a> {
    /// Its object hash.
    pub object: ObjectHash,
    /// Its length in bytes, as the source states it.
    pub object_length: u64,
    /// A name to show to a person, or empty. Another device chose it: it is no path, and an
    /// application that makes a file name of it removes what the file system reads as another
    /// directory or a special file (`object-transfer.md` 9.2).
    pub name: &'a str,
    /// Its media type without parameters, such as "text/plain", or empty. It says what the source
    /// claims, not that the content is safe to open.
    pub media_type: &'a str,
}

/// How a recipient answers an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OfferAnswer {
    /// It has taken note of the offer; it may read the object later, or not at all.
    Noted,
    /// It holds the object already.
    StoredAlready,
    /// It does not take the object.
    Declined,
    /// The object is longer than what it takes.
    TooLong,
}

impl OfferAnswer {
    /// Every value, in the order of the specification.
    pub const ALL: [Self; 4] = [Self::Noted, Self::StoredAlready, Self::Declined, Self::TooLong];

    /// Its value in a message.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::Noted => 0x01,
            Self::StoredAlready => 0x02,
            Self::Declined => 0x03,
            Self::TooLong => 0x04,
        }
    }

    /// The answer in the body of a response to an offer. One that this version does not know is read as
    /// [`Self::Noted`], which promises nothing. `None` for an empty body, which is no such response.
    #[must_use]
    pub fn read(body: &[u8]) -> Option<Self> {
        let value = *body.first()?;
        Some(Self::ALL.into_iter().find(|answer| answer.value() == value).unwrap_or(Self::Noted))
    }
}

/// How the transfer of an offered object ended at the recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectResult {
    /// The recipient has the whole object, has checked it and has stored it.
    Stored,
    /// The content that arrived has another hash or length, and the recipient has discarded it. The
    /// source compares the content it holds with the object hash before it answers another read.
    Mismatch,
    /// The recipient will not take the object, or not the rest of it.
    Abandoned,
}

impl ObjectResult {
    /// Every value, in the order of the specification.
    pub const ALL: [Self; 3] = [Self::Stored, Self::Mismatch, Self::Abandoned];

    /// Its value in a message.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::Stored => 0x01,
            Self::Mismatch => 0x02,
            Self::Abandoned => 0x03,
        }
    }

    /// The result with this value; one that this version does not know is read as [`Self::Abandoned`].
    fn of_value(value: u8) -> Self {
        Self::ALL.into_iter().find(|result| result.value() == value).unwrap_or(Self::Abandoned)
    }
}

/// An offer that this device answered with [`OfferAnswer::Noted`]. Only for such an object is a
/// result sent ([`ApplicationProtocols::send_object_result`]), once it is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotedOffer {
    source: KeyReference,
    object: ObjectHash,
}

impl NotedOffer {
    /// The offer of `object` by `source` that the application noted before a restart.
    #[must_use]
    pub const fn kept(source: KeyReference, object: ObjectHash) -> Self {
        Self { source, object }
    }

    /// The device that offered the object.
    #[must_use]
    pub const fn source(&self) -> &KeyReference {
        &self.source
    }

    /// The object.
    #[must_use]
    pub const fn object(&self) -> &ObjectHash {
        &self.object
    }
}

/// A request of Object Transfer to this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectRequest<'a> {
    /// A source offers an object; [`ApplicationProtocols::answer_object_offer`] answers it.
    Offer(ObjectOffer<'a>),
    /// A recipient asks for a range; [`ApplicationProtocols::send_object_range`] answers it, or
    /// [`ApplicationProtocols::send_error`] with [`ErrorCode::OBJECT_NOT_AVAILABLE`] for an object that
    /// this device does not hold or does not give to the recipient, or with [`ErrorCode::BUSY`].
    Read {
        /// The object.
        object: ObjectHash,
        /// The offset of the first byte asked for.
        offset: u64,
        /// The most bytes that the response can carry from there on, at least one. The object may have
        /// fewer.
        longest_data: usize,
    },
    /// A recipient says how the transfer of an object ended;
    /// [`ApplicationProtocols::take_object_result`] answers it. The result of an object that this
    /// device did not offer means nothing.
    Result {
        /// The object.
        object: ObjectHash,
        /// How it ended.
        result: ObjectResult,
    },
}

/// The body of a request as it was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestBody<'a> {
    Offer(ObjectOffer<'a>),
    Read { object: ObjectHash, offset: u64, length: u32 },
    Result { object: ObjectHash, result: ObjectResult },
}

impl<'a> RequestBody<'a> {
    /// Reads a body in a group whose hash has `hash_length` bytes. Bytes behind the fields are of a later
    /// version and are skipped (`object-transfer.md` 3).
    fn read(body: &'a [u8], hash_length: usize) -> Result<Self, ErrorCode> {
        let mut reader = Reader::new(body);
        let operation = reader.u8().ok_or(ErrorCode::MALFORMED_REQUEST)?;
        match operation {
            OPERATION_OFFER => Self::read_offer(reader, hash_length),
            OPERATION_READ => Self::read_read(reader, hash_length),
            OPERATION_RESULT => Self::read_result(reader, hash_length),
            _ => return Err(ErrorCode::NOT_SUPPORTED),
        }
        .ok_or(ErrorCode::MALFORMED_REQUEST)
    }

    fn read_offer(mut reader: Reader<'a>, hash_length: usize) -> Option<Self> {
        let object = ObjectHash::new(reader.bytes(hash_length)?)?;
        let object_length = reader.u64()?;
        let mut text = || {
            let length = usize::from(reader.u8()?);
            core::str::from_utf8(reader.bytes(length)?).ok()
        };
        let (name, media_type) = (text()?, text()?);
        media_type.is_ascii().then_some(Self::Offer(ObjectOffer { object, object_length, name, media_type }))
    }

    fn read_read(mut reader: Reader<'a>, hash_length: usize) -> Option<Self> {
        let object = ObjectHash::new(reader.bytes(hash_length)?)?;
        let (offset, length) = (reader.u64()?, reader.u32()?);
        (length > 0).then_some(Self::Read { object, offset, length })
    }

    fn read_result(mut reader: Reader<'a>, hash_length: usize) -> Option<Self> {
        let object = ObjectHash::new(reader.bytes(hash_length)?)?;
        Some(Self::Result { object, result: ObjectResult::of_value(reader.u8()?) })
    }

    /// Writes the body into `buffer` and gives its length.
    fn write(&self, buffer: &mut [u8]) -> Option<usize> {
        let mut writer = Writer::new(buffer);
        match *self {
            Self::Offer(ObjectOffer { object, object_length, name, media_type }) => {
                writer.u8(OPERATION_OFFER)?;
                writer.bytes(object.as_bytes())?;
                writer.u64(object_length)?;
                for text in [name, media_type] {
                    writer.u8(u8::try_from(text.len()).ok()?)?;
                    writer.bytes(text.as_bytes())?;
                }
            }
            Self::Read { object, offset, length } => {
                writer.u8(OPERATION_READ)?;
                writer.bytes(object.as_bytes())?;
                writer.u64(offset)?;
                writer.u32(length)?;
            }
            Self::Result { object, result } => {
                writer.u8(OPERATION_RESULT)?;
                writer.bytes(object.as_bytes())?;
                writer.u8(result.value())?;
            }
        }
        Some(writer.written())
    }
}

/// The body of the response to a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadResponse<'a> {
    pub(crate) object_length: u64,
    pub(crate) data: &'a [u8],
}

impl<'a> ReadResponse<'a> {
    /// Reads the response to a read of at most `length` bytes from `offset` on; `None` if it does not follow
    /// `object-transfer.md` 3.2: data longer than asked for or beyond the object, none although there are
    /// bytes at `offset`, or an offset beyond the object, for which there is an error.
    pub(crate) fn read(body: &'a [u8], offset: u64, length: u32) -> Option<Self> {
        let mut reader = Reader::new(body);
        let object_length = reader.u64()?;
        let data = reader.rest();
        let rest = object_length.checked_sub(offset)?;
        let given = u64::try_from(data.len()).ok()?;
        let follows = given <= u64::from(length) && given <= rest && (given > 0 || rest == 0);
        follows.then_some(Self { object_length, data })
    }
}

/// Why a request with this body is refused before it reaches the application.
pub(crate) fn refused_request(body: &[u8], hash_length: usize) -> Option<(ErrorCode, LogCause)> {
    let code = RequestBody::read(body, hash_length).err()?;
    let cause =
        if code == ErrorCode::NOT_SUPPORTED { LogCause::OperationNotSupported } else { LogCause::MalformedBody };
    Some((code, cause))
}

/// Whether `answer` is the body of a response to the request with the body `request`.
pub(crate) fn follows_request(request: &[u8], answer: &[u8], hash_length: usize) -> bool {
    match RequestBody::read(request, hash_length) {
        Ok(RequestBody::Offer(_)) => OfferAnswer::read(answer).is_some(),
        Ok(RequestBody::Read { offset, length, .. }) => ReadResponse::read(answer, offset, length).is_some(),
        // The body of the response to a result is empty.
        Ok(RequestBody::Result { .. }) => answer.is_empty(),
        Err(_) => false,
    }
}

/// The bytes of a range that fills `data_packets` data packets of its response; 0 for none. A range has at most
/// [`u32::MAX`] bytes, which is the answer for more packets than this range needs.
#[must_use]
pub fn object_range_length(data_packets: u32) -> u32 {
    let (packet, header) = packet_and_header();
    let bytes = u64::from(data_packets).saturating_mul(packet.into()).saturating_sub(header.into());
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

/// The data packets of a response that carries a range of `length` bytes (`object-transfer.md` 5.1).
fn packets_of_range(length: u32) -> u32 {
    let (packet, header) = packet_and_header();
    let bytes = u64::from(length).saturating_add(u64::from(header));
    u32::try_from(bytes.div_ceil(u64::from(packet))).unwrap_or(u32::MAX)
}

/// [`MAX_PAYLOAD_LENGTH`] and [`READ_RESPONSE_HEADER_LENGTH`] as the lengths of ranges are counted.
fn packet_and_header() -> (u32, u32) {
    let counted = |length: usize| u32::try_from(length).unwrap_or(u32::MAX);
    (counted(MAX_PAYLOAD_LENGTH), counted(READ_RESPONSE_HEADER_LENGTH))
}

impl ApplicationProtocols<'_> {
    // ---------------------------------------------------------------------------------------
    // What a source sends.

    /// Offers an object to `recipient`. The exchange ends with [`crate::Outcome::Response`], whose
    /// body [`OfferAnswer::read`] reads. An offer does not oblige this device to keep the object.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for an object hash that is not one of the cipher suite of the group or a
    /// media type that is not ASCII; [`Refusal::TooLong`] for a name or a media type longer than
    /// [`MAX_OBJECT_TEXT_LENGTH`]; why it was not sent.
    pub fn send_object_offer<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        recipient: &KeyReference,
        offer: &ObjectOffer<'_>,
    ) -> Result<ExchangeId, Refusal> {
        if !offer.media_type.is_ascii() {
            return Err(Refusal::InvalidArgument);
        }
        if offer.name.len() > MAX_OBJECT_TEXT_LENGTH || offer.media_type.len() > MAX_OBJECT_TEXT_LENGTH {
            return Err(Refusal::TooLong);
        }
        self.begin_object_exchange(device, now, recipient, &offer.object, ONE_PACKET, &RequestBody::Offer(*offer))
    }

    /// The object hash has as many bytes as a key reference: both are hashes of the one cipher suite of the
    /// group.
    fn begin_object_exchange<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        object: &ObjectHash,
        max_response_length: u32,
        request: &RequestBody<'_>,
    ) -> Result<ExchangeId, Refusal> {
        if object.as_bytes().len() != responder.as_bytes().len() {
            return Err(Refusal::InvalidArgument);
        }
        let mut body = [0; MAX_OFFER_LENGTH];
        let length = request.write(&mut body).ok_or(Refusal::TooLong)?;
        let body = body.get(..length).ok_or(Refusal::TooLong)?;
        self.begin_exchange(device, now, responder, OBJECT_TRANSFER, max_response_length, body)
    }

    // ---------------------------------------------------------------------------------------
    // What a recipient sends.

    /// Asks `source` for `length` bytes of `object` from `offset` on.
    pub(crate) fn send_object_read<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        source: &KeyReference,
        object: ObjectHash,
        offset: u64,
        length: u32,
    ) -> Result<ExchangeId, Refusal> {
        if length == 0 {
            return Err(Refusal::InvalidArgument);
        }
        let request = RequestBody::Read { object, offset, length };
        self.begin_object_exchange(device, now, source, &object, packets_of_range(length), &request)
    }

    /// Tells the source of a noted offer how the transfer ended. The exchange ends with
    /// [`crate::Outcome::Response`] and an empty body. [`ObjectResult::Stored`] is sent only once the
    /// object is checked and, if the application keeps it in nonvolatile memory, is there.
    ///
    /// # Errors
    ///
    /// Why it was not sent.
    pub fn send_object_result<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        offer: &NotedOffer,
        result: ObjectResult,
    ) -> Result<ExchangeId, Refusal> {
        let request = RequestBody::Result { object: offer.object, result };
        self.begin_object_exchange(device, now, &offer.source, &offer.object, ONE_PACKET, &request)
    }

    // ---------------------------------------------------------------------------------------
    // Requests to this device.

    /// What the request of an event [`crate::ProtocolEvent::Request`] with the protocol
    /// [`OBJECT_TRANSFER`] asks; `None` once it is answered. A request that does not follow the
    /// specification is refused without an event.
    #[must_use]
    pub fn object_request(&self, request: RequestHandle) -> Option<ObjectRequest<'_>> {
        let (_, body, longest_data) = self.held_object_request(request)?;
        Some(match body {
            RequestBody::Offer(offer) => ObjectRequest::Offer(offer),
            RequestBody::Read { object, offset, .. } => ObjectRequest::Read { object, offset, longest_data },
            RequestBody::Result { object, result } => ObjectRequest::Result { object, result },
        })
    }

    /// The sender and the body of a request of Object Transfer that waits for its answer, and the most data of
    /// its response.
    fn held_object_request(&self, request: RequestHandle) -> Option<(KeyReference, RequestBody<'_>, usize)> {
        let slot = self.find_request(request)?;
        let Incoming { sender, protocol, stage, .. } = self.tables.incoming.get(slot)?.as_ref()?;
        let IncomingStage::Request { max_response_length, .. } = *stage else { return None };
        if *protocol != OBJECT_TRANSFER {
            return None;
        }
        let body = RequestBody::read(self.request_body(request)?, sender.as_bytes().len()).ok()?;
        let asked = if let RequestBody::Read { length, .. } = body { length } else { 0 };
        let packets = max_response_length.min(self.limits.longest_message_sent);
        let longest = asked.min(object_range_length(packets));
        Some((*sender, body, usize::try_from(longest).unwrap_or(usize::MAX)))
    }

    /// Answers an offer. The source does not wait for the decision of a person: if a person decides, the
    /// answer is [`OfferAnswer::Noted`], and the reads or the result that follow show the decision. An
    /// offer that is not answered when the application calls [`Self::advance`] is declined.
    ///
    /// Gives the noted offer for [`Self::send_object_result`] if the answer is [`OfferAnswer::Noted`].
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for a request that has been answered or is no offer.
    pub fn answer_object_offer<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        request: RequestHandle,
        answer: OfferAnswer,
    ) -> Result<Option<NotedOffer>, Refusal> {
        self.follow(now, &device.state());
        let Some((source, RequestBody::Offer(ObjectOffer { object, .. }), _)) = self.held_object_request(request)
        else {
            return Err(Refusal::NotHeld);
        };
        self.respond(now, request, &[answer.value()])?;
        self.go_on(device, now);
        Ok((answer == OfferAnswer::Noted).then_some(NotedOffer { source, object }))
    }

    /// Declines the offers that the application polled and did not answer (`object-transfer.md` 3.1).
    pub(crate) fn decline_unanswered_offers(&mut self, now: u64) {
        for slot in 0..self.tables.incoming.len() {
            let handle = match self.tables.incoming.get(slot) {
                Some(Some(Incoming {
                    protocol: OBJECT_TRANSFER,
                    stage: IncomingStage::Request { handle, polled: true, .. },
                    ..
                })) => RequestHandle(*handle),
                _ => continue,
            };
            if matches!(self.held_object_request(handle), Some((_, RequestBody::Offer(_), _))) {
                // The place of the answer was taken with the request, so this does not fail.
                let _ = self.respond(now, handle, &[OfferAnswer::Declined.value()]);
            }
        }
    }

    /// Answers a read with the bytes of the object from the offset on: `data` begins there, and only its first
    /// `longest_data` bytes ([`ObjectRequest::Read`]) are sent. `object_length` is the length of the
    /// whole object. Gives the number of bytes sent, or `None` if the offset is above `object_length`: the
    /// recipient then gets the error `range_not_satisfiable`.
    ///
    /// The bytes are of the content that has the object hash. If the source knows that the content has
    /// changed since it was hashed, it answers with [`ErrorCode::OBJECT_NOT_AVAILABLE`].
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for a request that has been answered or is no read;
    /// [`Refusal::InvalidArgument`] for no data although the object has bytes at the offset, or for data
    /// that go beyond its end: the request then still waits for its answer.
    pub fn send_object_range<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        request: RequestHandle,
        object_length: u64,
        data: &[u8],
    ) -> Result<Option<usize>, Refusal> {
        self.follow(now, &device.state());
        let Some((_, RequestBody::Read { offset, .. }, longest_data)) = self.held_object_request(request) else {
            return Err(Refusal::NotHeld);
        };
        let slot = self.find_request(request).ok_or(Refusal::NotHeld)?;
        let Some(rest) = object_length.checked_sub(offset) else {
            let code = ErrorCode::RANGE_NOT_SATISFIABLE;
            let diagnostic = self.diagnostic(LogCause::AnsweredWithError.text());
            self.answer_request(now, slot, Some(code), |place, exchange| {
                write_error(place, exchange, code, diagnostic)
            })?;
            self.go_on(device, now);
            return Ok(None);
        };
        if u64::try_from(data.len()).map_or(true, |given| given > rest) || (data.is_empty() && rest > 0) {
            return Err(Refusal::InvalidArgument);
        }
        let data = data.get(..longest_data).unwrap_or(data);
        self.answer_request(now, slot, None, |place, exchange| {
            let mut writer = Writer::new(place);
            MessageHeader::response(exchange).write(&mut writer)?;
            writer.u64(object_length)?;
            writer.bytes(data)?;
            Some(writer.written())
        })?;
        self.go_on(device, now);
        Ok(Some(data.len()))
    }

    /// Takes the result of a transfer and answers it with the empty response.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for a request that has been answered or is no result.
    pub fn take_object_result<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        request: RequestHandle,
    ) -> Result<(ObjectHash, ObjectResult), Refusal> {
        self.follow(now, &device.state());
        let Some((_, RequestBody::Result { object, result }, _)) = self.held_object_request(request) else {
            return Err(Refusal::NotHeld);
        };
        self.respond(now, request, &[])?;
        self.go_on(device, now);
        Ok((object, result))
    }
}

const _: () = assert!(
    EXCHANGE_HEADER_LENGTH + OFFER_RESPONSE_LENGTH <= MAX_PAYLOAD_LENGTH
        && crate::REQUEST_HEADER_LENGTH + MAX_OFFER_LENGTH <= MAX_PAYLOAD_LENGTH,
    "the requests and their short responses have one data packet"
);
