// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The message header (format 3.1), the version on the wire (format 3.2), the tail of a later
//! minor version (format 3.3), and reading any message by its kind (format 3.5).

use super::bootstrap::{
    BootstrapDeviceAnnouncement, BootstrapHostAnnouncement, BootstrappingCode, BootstrappingCodeFromDevice,
    BootstrappingCodeNamedDevice, NewDeviceAnnouncement, ShortCodeAnnouncement, ShortCodeConfirmation,
    ShortCodeDeviceAnnouncement, ShortCodeDeviceConfirmation, ShortCodeHostAnnouncement,
};
use super::error::{Check, DecodeError, EncodeError, EncodeProblem, Place};
use super::group_copy::{GroupCopy, RecoveryKeyProof};
use super::group_state::{
    DisplayNames, FullGroupState, GroupClosure, GroupState, GroupStateCertificate, OwnerKeyConfirmation, OwnerKeyUpdate,
};
use super::kinds::MessageKind;
use super::list::Element;
use super::numbers::{CODE_SECRET_LENGTH, OWN_MAJOR_VERSION, OWN_MINOR_VERSION};
use super::packet::Packet;
use super::reader::Reader;
use super::session::{
    AddressedSessionAnnouncement, AnnouncementWithLine, AnnouncementWithState, CopiedKeyEvidence, HostLine,
    KeyNotInGroup, SessionAnnouncement,
};
use super::suite::CipherSuite;
use super::writer::{Counter, Sink, put_fixed, put_u8, put_u16, put_u32};

/// Bytes of `MessageHeader`: two versions, the kind and a 4-byte length (format 3.1).
pub const MESSAGE_HEADER_LENGTH: usize = 7;
/// Bytes every message begins with in every major version: the two versions and the kind
/// (format 3.6).
pub(crate) const INVARIANT_HEADER_LENGTH: usize = 3;

const MAJOR_PLACE: Place = Place::new("MessageHeader", "major_version", "3.2");
const KIND_PLACE: Place = Place::new("MessageHeader", "kind", "3.1");
const LENGTH_PLACE: Place = Place::new("MessageHeader", "length", "3.1");
const TAIL_PLACE: Place = Place::new("MessageHeader", "tail", "3.3");
const SUITE_PLACE: Place = Place::new("CipherSuite", "cipher_suite", "3.5");

/// `MessageHeader` (format 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MessageHeader {
    /// `major_version`.
    pub(crate) major_version: u8,
    /// `minor_version`.
    pub(crate) minor_version: u8,
    /// `kind`.
    pub(crate) kind: MessageKind,
    /// `length`: the bytes after the `length` field; `None` for a packet, which has none.
    pub(crate) length: Option<u32>,
}

/// Reads the header at the start of `bytes`: the three bytes every major version keeps first,
/// then, for any message but a packet, the length (format 3.1, 3.6, 9.1).
///
/// # Errors
///
/// Another major version (checked after the first three bytes, format 3.6), an unknown kind,
/// or bytes that end inside the header.
pub(crate) fn read_message_header(bytes: &[u8]) -> Result<MessageHeader, DecodeError> {
    let mut reader = Reader::new(bytes);
    let major_version = reader.u8(MAJOR_PLACE).map_err(as_length)?;
    let minor_version = reader.u8(MAJOR_PLACE).map_err(as_length)?;
    let kind_value = reader.u8(KIND_PLACE).map_err(as_length)?;
    if major_version != OWN_MAJOR_VERSION {
        return Err(DecodeError::new(Check::MajorVersion, MAJOR_PLACE));
    }
    let kind = MessageKind::from_value(kind_value).ok_or(DecodeError::new(Check::UnknownKind, KIND_PLACE))?;
    let length = if kind == MessageKind::Packet { None } else { Some(reader.u32(LENGTH_PLACE).map_err(as_length)?) };
    Ok(MessageHeader { major_version, minor_version, kind, length })
}

impl MessageKind {
    /// The kind of the message or packet that `bytes` begin with (format 3.1, 9.1). `None` if the bytes end
    /// inside the header, or the header names another major version or a kind this library does not know.
    #[must_use]
    pub fn of_message(bytes: &[u8]) -> Option<Self> {
        read_message_header(bytes).ok().map(|header| header.kind)
    }
}

const fn as_length(error: DecodeError) -> DecodeError {
    DecodeError::new(Check::Length, error.place)
}

/// A message other than a packet, cut out of the bytes that hold it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Frame<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// The bytes after the header.
    pub(crate) content: &'a [u8],
}

/// Where the `cipher_suite` field of a message of `kind` starts, counted from the first byte after
/// the header, for a kind that has one of its own; every field before it has a length that does
/// not depend on the cipher suite (format 7.1, 7.3, 8.1, 8.4, 8.6).
const fn suite_field_offset(kind: MessageKind) -> Option<usize> {
    match kind {
        MessageKind::GroupClosure
        | MessageKind::OwnerKeyUpdate
        | MessageKind::GroupStateCertificate
        | MessageKind::CopiedKeyEvidence
        | MessageKind::BootstrapHostAnnouncement
        | MessageKind::ShortCodeHostAnnouncement
        | MessageKind::GroupCopy
        | MessageKind::RecoveryKeyProof
        | MessageKind::OwnerKeyConfirmation => Some(0),
        MessageKind::BootstrappingCode | MessageKind::BootstrappingCodeNamedDevice => Some(CODE_SECRET_LENGTH),
        MessageKind::GroupState
        | MessageKind::FullGroupState
        | MessageKind::DisplayNames
        | MessageKind::SessionAnnouncement
        | MessageKind::AddressedSessionAnnouncement
        | MessageKind::BootstrappingCodeFromDevice
        | MessageKind::NewDeviceAnnouncement
        | MessageKind::BootstrapDeviceAnnouncement
        | MessageKind::Packet
        | MessageKind::HostLine
        | MessageKind::AnnouncementWithLine
        | MessageKind::ShortCodeAnnouncement
        | MessageKind::ShortCodeDeviceAnnouncement
        | MessageKind::ShortCodeConfirmation
        | MessageKind::KeyNotInGroup
        | MessageKind::AnnouncementWithState
        | MessageKind::ShortCodeDeviceConfirmation => None,
    }
}

/// The bytes from the `cipher_suite` field on of the message of `kind` that starts with `start`
/// and whose `length` is `length`, for a kind that names its suite before any field whose length
/// depends on the suite; never bytes past the end of the message.
///
/// A group state names its suite in the owner key confirmation it begins with (format 6.1): the
/// field is read only behind a header of that kind and within the length that header gives.
/// Behind a header of another kind, or one cut off, a group state names no suite here, and the
/// reading of the message names the rule it breaks.
///
/// # Errors
///
/// A group state whose owner key confirmation has another major version or a kind this library
/// does not know: Section 3.5 lists both before the cipher suite.
fn suite_field(start: &[u8], kind: MessageKind, length: Option<u32>) -> Result<Option<&[u8]>, DecodeError> {
    let own = own_bytes(start, length);
    let from_field = |kind| suite_field_offset(kind).and_then(|offset| MESSAGE_HEADER_LENGTH.checked_add(offset));
    if kind != MessageKind::GroupState {
        return Ok(from_field(kind).and_then(|from| own.get(from..)));
    }
    let Some(confirmation) = own.get(MESSAGE_HEADER_LENGTH..) else {
        return Ok(None);
    };
    let header = match read_message_header(confirmation) {
        Ok(header) => header,
        Err(error) if error.check == Check::Length => return Ok(None),
        Err(error) => return Err(error),
    };
    if header.kind != MessageKind::OwnerKeyConfirmation {
        return Ok(None);
    }
    Ok(from_field(header.kind).and_then(|from| own_bytes(confirmation, header.length).get(from..)))
}

/// The cipher suite the message `bytes` names in its own `cipher_suite` field, for a kind that
/// has one before any field whose length depends on the suite (format 7.1, 7.3, 8.1, 8.4,
/// 8.6); `None` for another kind, a value that names no suite, or bytes that end before it.
#[must_use]
pub(crate) fn named_cipher_suite(bytes: &[u8]) -> Option<CipherSuite> {
    let header = read_message_header(bytes).ok()?;
    let mut field = Reader::new(suite_field(bytes, header.kind, header.length).ok()??);
    CipherSuite::from_value(field.u16(SUITE_PLACE).ok()?)
}

/// The bytes of the message that starts with `start` and whose `length` is `length`, as far as
/// they go: never those of what follows it (format 3.1).
fn own_bytes(start: &[u8], length: Option<u32>) -> &[u8] {
    let whole = length
        .and_then(|length| usize::try_from(length).ok())
        .and_then(|length| length.checked_add(MESSAGE_HEADER_LENGTH))
        .map_or(start.len(), |whole| whole.min(start.len()));
    start.get(..whole).unwrap_or(start)
}

/// Checks the `cipher_suite` field of a message of `kind` that starts with `start` and whose
/// `length` is `length`, before its length: Section 3.5 lists the cipher suite before the
/// length, so a message that breaks both is discarded for its cipher suite. A field cut off by
/// the end of the message or of the bytes is left to the length check.
fn check_suite_before_length(
    start: &[u8],
    kind: MessageKind,
    length: Option<u32>,
    suite: CipherSuite,
) -> Result<(), DecodeError> {
    let Some(field) = suite_field(start, kind, length)? else {
        return Ok(());
    };
    let mut field = Reader::new(field);
    if field.peek_rest().len() < SUITE_FIELD_LENGTH {
        return Ok(());
    }
    read_suite(&mut field, suite).map(|_| ())
}

/// Whether `suite` defines messages of `kind`: a suite without the short bootstrapping code, or
/// without one of its messages, defines none of them, and for its receiver they are of a kind it
/// does not know, checked before anything else in the message (format 4.2, 3.5).
fn kind_defined(kind: MessageKind, suite: CipherSuite) -> bool {
    let lengths = suite.lengths();
    match kind {
        MessageKind::ShortCodeAnnouncement => lengths.short_code_salt.is_some(),
        MessageKind::ShortCodeHostAnnouncement => lengths.short_code_element.is_some(),
        MessageKind::ShortCodeDeviceAnnouncement => {
            lengths.short_code_element.is_some() && lengths.short_code_device_announcement_confirmation.is_some()
        }
        MessageKind::ShortCodeConfirmation => lengths.short_code_host_confirmation.is_some(),
        MessageKind::ShortCodeDeviceConfirmation => lengths.short_code_device_confirmation.is_some(),
        _ => true,
    }
}

/// `CPB_CHECK_UNKNOWN_KIND` for a message of a kind that `suite` does not define.
fn check_kind_defined(kind: MessageKind, suite: CipherSuite) -> Result<(), DecodeError> {
    if kind_defined(kind, suite) { Ok(()) } else { Err(DecodeError::new(Check::UnknownKind, KIND_PLACE)) }
}

/// Reads a whole message of kind `expected` from `reader`, by its own header and length.
///
/// A message whose length runs past the bytes of the reader breaks the length rule (format 3.5);
/// a message of another known kind than its field may hold is malformed (format 2.2). The cipher
/// suite of a message that names one is checked before its length, in the order of format 3.5.
pub(crate) fn read_frame<'a>(
    reader: &mut Reader<'a>,
    expected: MessageKind,
    place: Place,
    suite: CipherSuite,
) -> Result<Frame<'a>, DecodeError> {
    let start = reader.peek_rest();
    let header = read_message_header(start)?;
    if header.kind != expected {
        return Err(DecodeError::malformed(place));
    }
    check_kind_defined(header.kind, suite)?;
    check_suite_before_length(start, header.kind, header.length, suite)?;
    let length = header.length.ok_or(DecodeError::malformed(place))?;
    let content_length = usize::try_from(length).map_err(|_| DecodeError::new(Check::Length, LENGTH_PLACE))?;
    let whole_length =
        content_length.checked_add(MESSAGE_HEADER_LENGTH).ok_or(DecodeError::new(Check::Length, LENGTH_PLACE))?;
    let whole = reader.bytes(whole_length, LENGTH_PLACE).map_err(as_length)?;
    let content = whole.get(MESSAGE_HEADER_LENGTH..).ok_or(DecodeError::new(Check::Length, LENGTH_PLACE))?;
    Ok(Frame { minor_version: header.minor_version, content })
}

/// A signed message cut into its fields and its signature (format 3.4).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SignedFrame<'a> {
    pub(crate) minor_version: u8,
    pub(crate) fields: Reader<'a>,
    pub(crate) signature: &'a [u8],
}

const SIGNATURE_PLACE: Place = Place::new("signed message", "signature", "3.4");

/// Splits a whole signed message, as it was received, into its to-be-signed bytes, everything
/// from `major_version` up to the last byte before the signature, the tail included, and its
/// signature of `signature_length` bytes (format 3.4). The verifier uses these bytes as they
/// came, so that a tail it does not know is covered too.
///
/// # Errors
///
/// The message is shorter than its header and a signature.
pub(crate) fn split_signature(message: &[u8], signature_length: usize) -> Result<(&[u8], &[u8]), DecodeError> {
    let shortest =
        MESSAGE_HEADER_LENGTH.checked_add(signature_length).ok_or(DecodeError::new(Check::Length, SIGNATURE_PLACE))?;
    if message.len() < shortest {
        return Err(DecodeError::new(Check::Length, SIGNATURE_PLACE));
    }
    let to_be_signed_length = message.len().saturating_sub(signature_length);
    message.split_at_checked(to_be_signed_length).ok_or(DecodeError::new(Check::Length, SIGNATURE_PLACE))
}

impl<'a> Frame<'a> {
    /// The signature is the last field and its length is set by the suite, so it is found from
    /// the length without reading the tail (format 3.3).
    pub(crate) fn signed(self, signature_length: usize, place: Place) -> Result<SignedFrame<'a>, DecodeError> {
        let fields_length = self.content.len().checked_sub(signature_length).ok_or(DecodeError::malformed(place))?;
        let (fields, signature) = self.content.split_at_checked(fields_length).ok_or(DecodeError::malformed(place))?;
        Ok(SignedFrame { minor_version: self.minor_version, fields: Reader::new(fields), signature })
    }

    /// A reader over the fields of an unsigned message.
    pub(crate) const fn fields(self) -> Reader<'a> {
        Reader::new(self.content)
    }
}

/// Whether `minor_version` is later than the core's own, so that a message of it may carry a
/// tail (format 3.3).
pub(crate) const fn is_later_minor_version(minor_version: u8) -> bool {
    minor_version > OWN_MINOR_VERSION
}

/// Takes the bytes after the last known field: the tail of a later minor version, which the
/// receiver skips; in its own or an earlier minor version such bytes make the message malformed
/// (format 3.3).
pub(crate) fn read_tail<'a>(fields: &mut Reader<'a>, minor_version: u8) -> Result<&'a [u8], DecodeError> {
    let tail = fields.take_rest();
    if !tail.is_empty() && !is_later_minor_version(minor_version) {
        return Err(DecodeError::malformed(TAIL_PLACE));
    }
    Ok(tail)
}

/// Checks that the content of a packet, which has no tail, has no bytes beyond its last field in
/// any minor version (format 3.3, 3.5).
pub(crate) fn finish_without_tail(fields: &Reader<'_>, place: Place) -> Result<(), DecodeError> {
    if fields.is_empty() { Ok(()) } else { Err(DecodeError::malformed(place)) }
}

/// The signature of a message being written: its bytes and the length the suite sets.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SignatureField<'s> {
    pub(crate) bytes: &'s [u8],
    pub(crate) length: usize,
    pub(crate) place: Place,
}

/// What of a message to write: the whole message, or its to-be-signed bytes, everything from
/// `major_version` up to the last byte before the signature (format 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Extent {
    Whole,
    ToBeSigned,
}

/// Writes a message of `kind`: its header with the length of the fields, the tail and the
/// signature, then the fields, the tail and, for the whole message, the signature. A tail is
/// written only in a later minor version than the core's own (format 3.3).
pub(crate) fn write_message<S: Sink + ?Sized>(
    sink: &mut S,
    kind: MessageKind,
    minor_version: u8,
    tail: &[u8],
    signature: Option<SignatureField<'_>>,
    extent: Extent,
    fields: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    if !tail.is_empty() && !is_later_minor_version(minor_version) {
        return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, TAIL_PLACE));
    }
    let too_long = EncodeError::new(EncodeProblem::TooLong, LENGTH_PLACE);
    let mut counter = Counter::new();
    fields(&mut counter)?;
    let fields_length = counter.total();
    let signature_length = signature.map_or(0, |field| field.length);
    let content_length = fields_length
        .checked_add(tail.len())
        .and_then(|length| length.checked_add(signature_length))
        .ok_or(too_long)?;
    let length = u32::try_from(content_length).map_err(|_| too_long)?;
    put_u8(sink, OWN_MAJOR_VERSION, MAJOR_PLACE)?;
    put_u8(sink, minor_version, MAJOR_PLACE)?;
    put_u8(sink, kind.value(), KIND_PLACE)?;
    put_u32(sink, length, LENGTH_PLACE)?;
    let mut forward = Forward::to(sink);
    fields(&mut forward)?;
    forward.check_written(fields_length, LENGTH_PLACE)?;
    forward.put(tail, TAIL_PLACE)?;
    match (signature, extent) {
        (Some(field), Extent::Whole) => put_fixed(&mut forward, field.bytes, field.length, field.place),
        _ => Ok(()),
    }
}

/// The header of a message of `kind` in the core's own version whose content has `length` bytes: that of
/// a message put together part by part (format 3.1).
#[must_use]
pub(crate) fn message_header_bytes(kind: MessageKind, length: u32) -> [u8; MESSAGE_HEADER_LENGTH] {
    let [first, second, third, fourth] = length.to_be_bytes();
    [OWN_MAJOR_VERSION, OWN_MINOR_VERSION, kind.value(), first, second, third, fourth]
}

/// Passes `dyn Sink` writes through to a sink of any type, and counts their bytes.
pub(super) struct Forward<'s, S: Sink + ?Sized> {
    sink: &'s mut S,
    written: usize,
}

impl<'s, S: Sink + ?Sized> Forward<'s, S> {
    /// Nothing passed through yet.
    pub(super) const fn to(sink: &'s mut S) -> Self {
        Self { sink, written: 0 }
    }

    /// Checks that as many bytes passed through as `counted`, the number a length field already
    /// written says: fields counted and then written must give the same bytes both times.
    ///
    /// # Errors
    ///
    /// Another number of bytes, at `place`: what was written is no message.
    pub(super) fn check_written(&self, counted: usize, place: Place) -> Result<(), EncodeError> {
        if self.written == counted { Ok(()) } else { Err(EncodeError::new(EncodeProblem::FieldLength, place)) }
    }
}

impl<S: Sink + ?Sized> Sink for Forward<'_, S> {
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError> {
        self.written = self.written.checked_add(bytes.len()).ok_or(EncodeError::new(EncodeProblem::TooLong, place))?;
        self.sink.put(bytes, place)
    }
}

/// Reads a `CipherSuite` field, which must be the suite the receiver uses: a device takes part
/// in a group of one suite (format 4.1, 4.11), so another value names a suite it does not use
/// (format 3.5).
pub(crate) fn read_suite(reader: &mut Reader<'_>, suite: CipherSuite) -> Result<CipherSuite, DecodeError> {
    let value = reader.u16(SUITE_PLACE)?;
    if CipherSuite::from_value(value) == Some(suite) {
        Ok(suite)
    } else {
        Err(DecodeError::new(Check::CipherSuite, SUITE_PLACE))
    }
}

/// Length in bytes of a `CipherSuite` field (format 4.2: `uint16`).
const SUITE_FIELD_LENGTH: usize = 2;

/// Refuses a value whose `cipher_suite` is not `suite`, the suite of the message or structure it
/// is written into: the reader of that suite would refuse it (format 3.5, 4.1).
pub(crate) fn check_suite_for(value: CipherSuite, suite: CipherSuite) -> Result<(), EncodeError> {
    if value == suite { Ok(()) } else { Err(EncodeError::new(EncodeProblem::ValueOutOfRange, SUITE_PLACE)) }
}

/// Writes a `CipherSuite` field.
pub(crate) fn write_suite<S: Sink + ?Sized>(sink: &mut S, suite: CipherSuite) -> Result<(), EncodeError> {
    put_u16(sink, suite.value(), SUITE_PLACE)
}

/// Reads a whole message that the transport delivered (format 3.5): its length must be the
/// bytes delivered (format 12).
pub(crate) fn read_whole<'a, T: Element<'a>>(bytes: &'a [u8], suite: CipherSuite) -> Result<T, DecodeError> {
    let mut reader = Reader::new(bytes);
    let message = T::read(&mut reader, suite)?;
    if reader.is_empty() { Ok(message) } else { Err(DecodeError::new(Check::Length, LENGTH_PLACE)) }
}

/// Any bus message, read by the kind in its header (format 3.1, A.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnyMessage<'a> {
    /// A `GroupState` message.
    GroupState(GroupState<'a>),
    /// A `FullGroupState` message.
    FullGroupState(FullGroupState<'a>),
    /// A `DisplayNames` message.
    DisplayNames(DisplayNames<'a>),
    /// A `GroupClosure` message.
    GroupClosure(GroupClosure<'a>),
    /// A `OwnerKeyUpdate` message.
    OwnerKeyUpdate(OwnerKeyUpdate<'a>),
    /// A `GroupStateCertificate` message.
    GroupStateCertificate(GroupStateCertificate<'a>),
    /// A `SessionAnnouncement` message.
    SessionAnnouncement(SessionAnnouncement<'a>),
    /// A `AddressedSessionAnnouncement` message.
    AddressedSessionAnnouncement(AddressedSessionAnnouncement<'a>),
    /// A `CopiedKeyEvidence` message.
    CopiedKeyEvidence(CopiedKeyEvidence<'a>),
    /// A `BootstrappingCode` message.
    BootstrappingCode(BootstrappingCode<'a>),
    /// A `BootstrappingCodeNamedDevice` message.
    BootstrappingCodeNamedDevice(BootstrappingCodeNamedDevice<'a>),
    /// A `BootstrappingCodeFromDevice` message.
    BootstrappingCodeFromDevice(BootstrappingCodeFromDevice<'a>),
    /// A `NewDeviceAnnouncement` message.
    NewDeviceAnnouncement(NewDeviceAnnouncement<'a>),
    /// A `BootstrapHostAnnouncement` message.
    BootstrapHostAnnouncement(BootstrapHostAnnouncement<'a>),
    /// A `BootstrapDeviceAnnouncement` message.
    BootstrapDeviceAnnouncement(BootstrapDeviceAnnouncement<'a>),
    /// A `Packet` message.
    Packet(Packet<'a>),
    /// A `HostLine` message.
    HostLine(HostLine<'a>),
    /// A `AnnouncementWithLine` message.
    AnnouncementWithLine(AnnouncementWithLine<'a>),
    /// A `ShortCodeAnnouncement` message.
    ShortCodeAnnouncement(ShortCodeAnnouncement<'a>),
    /// A `ShortCodeHostAnnouncement` message.
    ShortCodeHostAnnouncement(ShortCodeHostAnnouncement<'a>),
    /// A `ShortCodeDeviceAnnouncement` message.
    ShortCodeDeviceAnnouncement(ShortCodeDeviceAnnouncement<'a>),
    /// A `ShortCodeConfirmation` message.
    ShortCodeConfirmation(ShortCodeConfirmation<'a>),
    /// A `KeyNotInGroup` message.
    KeyNotInGroup(KeyNotInGroup<'a>),
    /// A `AnnouncementWithState` message.
    AnnouncementWithState(AnnouncementWithState<'a>),
    /// A `ShortCodeDeviceConfirmation` message.
    ShortCodeDeviceConfirmation(ShortCodeDeviceConfirmation<'a>),
    /// A `GroupCopy` message.
    GroupCopy(GroupCopy<'a>),
    /// A `RecoveryKeyProof` message.
    RecoveryKeyProof(RecoveryKeyProof<'a>),
    /// An `OwnerKeyConfirmation` message.
    OwnerKeyConfirmation(OwnerKeyConfirmation<'a>),
}

impl<'a> AnyMessage<'a> {
    /// Reads one whole message that the transport delivered, in the suite `suite` of the
    /// receiver's group, and checks it as format 3.5 says, except the signatures and
    /// encapsulations, which need the keys.
    ///
    /// # Errors
    ///
    /// The message breaks a rule of format 3.5; the error names the rule and the field.
    pub fn decode(bytes: &'a [u8], suite: CipherSuite) -> Result<Self, DecodeError> {
        let header = read_message_header(bytes)?;
        // A kind the suite does not define, then the cipher suite, come before the length in the
        // order of format 3.5.
        check_kind_defined(header.kind, suite)?;
        // The bytes delivered are the message: its own length is checked against them next.
        check_suite_before_length(bytes, header.kind, None, suite)?;
        // The length is checked against the bytes delivered before any field is read, so that a
        // wrong length is named as such and not as the field it cuts (format 3.5, 12).
        if let Some(length) = header.length {
            let delivered = bytes.len().checked_sub(MESSAGE_HEADER_LENGTH);
            if delivered.and_then(|after| u32::try_from(after).ok()) != Some(length) {
                return Err(DecodeError::new(Check::Length, LENGTH_PLACE));
            }
        }
        let message = match header.kind {
            MessageKind::GroupState => Self::GroupState(read_whole(bytes, suite)?),
            MessageKind::FullGroupState => Self::FullGroupState(read_whole(bytes, suite)?),
            MessageKind::DisplayNames => Self::DisplayNames(read_whole(bytes, suite)?),
            MessageKind::GroupClosure => Self::GroupClosure(read_whole(bytes, suite)?),
            MessageKind::OwnerKeyUpdate => Self::OwnerKeyUpdate(read_whole(bytes, suite)?),
            MessageKind::GroupStateCertificate => Self::GroupStateCertificate(read_whole(bytes, suite)?),
            MessageKind::SessionAnnouncement => Self::SessionAnnouncement(read_whole(bytes, suite)?),
            MessageKind::AddressedSessionAnnouncement => Self::AddressedSessionAnnouncement(read_whole(bytes, suite)?),
            MessageKind::CopiedKeyEvidence => Self::CopiedKeyEvidence(read_whole(bytes, suite)?),
            MessageKind::BootstrappingCode => Self::BootstrappingCode(read_whole(bytes, suite)?),
            MessageKind::BootstrappingCodeNamedDevice => Self::BootstrappingCodeNamedDevice(read_whole(bytes, suite)?),
            MessageKind::BootstrappingCodeFromDevice => Self::BootstrappingCodeFromDevice(read_whole(bytes, suite)?),
            MessageKind::NewDeviceAnnouncement => Self::NewDeviceAnnouncement(read_whole(bytes, suite)?),
            MessageKind::BootstrapHostAnnouncement => Self::BootstrapHostAnnouncement(read_whole(bytes, suite)?),
            MessageKind::BootstrapDeviceAnnouncement => Self::BootstrapDeviceAnnouncement(read_whole(bytes, suite)?),
            MessageKind::Packet => Self::Packet(Packet::decode(bytes, suite)?),
            MessageKind::HostLine => Self::HostLine(read_whole(bytes, suite)?),
            MessageKind::AnnouncementWithLine => Self::AnnouncementWithLine(read_whole(bytes, suite)?),
            MessageKind::ShortCodeAnnouncement => Self::ShortCodeAnnouncement(read_whole(bytes, suite)?),
            MessageKind::ShortCodeHostAnnouncement => Self::ShortCodeHostAnnouncement(read_whole(bytes, suite)?),
            MessageKind::ShortCodeDeviceAnnouncement => Self::ShortCodeDeviceAnnouncement(read_whole(bytes, suite)?),
            MessageKind::ShortCodeConfirmation => Self::ShortCodeConfirmation(read_whole(bytes, suite)?),
            MessageKind::KeyNotInGroup => Self::KeyNotInGroup(read_whole(bytes, suite)?),
            MessageKind::AnnouncementWithState => Self::AnnouncementWithState(read_whole(bytes, suite)?),
            MessageKind::ShortCodeDeviceConfirmation => Self::ShortCodeDeviceConfirmation(read_whole(bytes, suite)?),
            MessageKind::GroupCopy => Self::GroupCopy(read_whole(bytes, suite)?),
            MessageKind::RecoveryKeyProof => Self::RecoveryKeyProof(read_whole(bytes, suite)?),
            MessageKind::OwnerKeyConfirmation => Self::OwnerKeyConfirmation(read_whole(bytes, suite)?),
        };
        Ok(message)
    }

    /// Writes the message in its one encoding; a message read and written again gives the same
    /// bytes.
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn encode<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        match self {
            Self::GroupState(message) => message.write(suite, sink),
            Self::FullGroupState(message) => message.write(suite, sink),
            Self::DisplayNames(message) => message.write(suite, sink),
            Self::GroupClosure(message) => message.write(suite, sink),
            Self::OwnerKeyUpdate(message) => message.write(suite, sink),
            Self::GroupStateCertificate(message) => message.write(suite, sink),
            Self::SessionAnnouncement(message) => message.write(suite, sink),
            Self::AddressedSessionAnnouncement(message) => message.write(suite, sink),
            Self::CopiedKeyEvidence(message) => message.write(suite, sink),
            Self::BootstrappingCode(message) => message.write(suite, sink),
            Self::BootstrappingCodeNamedDevice(message) => message.write(suite, sink),
            Self::BootstrappingCodeFromDevice(message) => message.write(suite, sink),
            Self::NewDeviceAnnouncement(message) => message.write(suite, sink),
            Self::BootstrapHostAnnouncement(message) => message.write(suite, sink),
            Self::BootstrapDeviceAnnouncement(message) => message.write(suite, sink),
            Self::Packet(message) => message.encode(suite, sink),
            Self::HostLine(message) => message.write(suite, sink),
            Self::AnnouncementWithLine(message) => message.write(suite, sink),
            Self::ShortCodeAnnouncement(message) => message.write(suite, sink),
            Self::ShortCodeHostAnnouncement(message) => message.write(suite, sink),
            Self::ShortCodeDeviceAnnouncement(message) => message.write(suite, sink),
            Self::ShortCodeConfirmation(message) => message.write(suite, sink),
            Self::KeyNotInGroup(message) => message.write(suite, sink),
            Self::AnnouncementWithState(message) => message.write(suite, sink),
            Self::ShortCodeDeviceConfirmation(message) => message.write(suite, sink),
            Self::GroupCopy(message) => message.write(suite, sink),
            Self::RecoveryKeyProof(message) => message.write(suite, sink),
            Self::OwnerKeyConfirmation(message) => message.write(suite, sink),
        }
    }
}
