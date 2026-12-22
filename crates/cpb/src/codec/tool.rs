// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The exchange with the group owner's tool (format 11): the owner request, its sealed content,
//! the owner request authorization, the host response and its sealed content.
//!
//! An `OwnerRequest` and a `HostResponse` have no tail: their ciphertext runs to the end of the
//! message, and their sealed content has no bytes beyond its last field in any minor version
//! (format 3.3, 3.5, 11.3).

use super::bootstrap::AdmissionRequest;
use super::error::{Check, DecodeError, EncodeError, EncodeProblem, Place};
use super::frame::{
    Extent, SignatureField, finish_without_tail, read_frame, read_message_header, read_tail, write_message,
};
use super::group_state::{FullGroupState, GroupClosure, OwnerKeyUpdate};
use super::kinds::MessageKind;
use super::list::{Element, LengthWidth, List, read_opaque_list, write_opaque_list};
use super::numbers::{FOUR_BYTE_LIST_CEILING, MAX_MEMBER_LIST_ELEMENTS};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Sink, put_fixed};

const OWNER_REQUEST: Place = Place::new("OwnerRequest", "header", "11.3");
const OWNER_REQUEST_RECIPIENT: Place = Place::new("OwnerRequest", "recipient", "11.3");
const OWNER_REQUEST_SESSION: Place = Place::new("OwnerRequest", "recipient_session", "11.3");
const OWNER_REQUEST_ENC: Place = Place::new("OwnerRequest", "enc", "11.3");
const OWNER_REQUEST_CIPHERTEXT: Place = Place::new("OwnerRequest", "ciphertext", "11.3");

/// The length field of the list of messages that opens `OwnerRequestContent` and
/// `HostResponseContent` (format 11.3, 11.4).
const CONTENT_LIST_LENGTH: usize = 4;

/// The fewest bytes of a ciphertext: the tag and a content that holds at least the length of its
/// list (format 11.3, 11.4, 13.4); a shorter one is discarded before it is opened. A content too
/// short for the rest of its fields is found when it is read after opening.
fn shortest_ciphertext(suite: CipherSuite) -> usize {
    suite.lengths().aead_tag.saturating_add(CONTENT_LIST_LENGTH)
}

/// `OwnerRequest` (format 11.3): a request of the tool, sealed to a session of the recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRequest<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `recipient`: its key reference, Nh bytes.
    pub recipient: &'a [u8],
    /// `recipient_session`: its session reference, Nh bytes.
    pub recipient_session: &'a [u8],
    /// `enc`, Nenc bytes.
    pub enc: &'a [u8],
    /// `ciphertext`: the sealed `OwnerRequestContent`, to the end of the message.
    pub ciphertext: &'a [u8],
}

impl<'a> OwnerRequest<'a> {
    /// The associated data of the sealing: the bytes of `message`, the `OwnerRequest` this value was
    /// read from, from `major_version` to the end of `enc` (format 11.3).
    ///
    /// # Errors
    ///
    /// `message` is shorter than the clear part of this request.
    pub fn associated_data(&self, message: &'a [u8], suite: CipherSuite) -> Result<&'a [u8], DecodeError> {
        let clear = Self::ciphertext_offset(suite).ok_or(DecodeError::new(Check::Length, OWNER_REQUEST))?;
        message.get(..clear).ok_or(DecodeError::new(Check::Length, OWNER_REQUEST))
    }

    fn ciphertext_offset(suite: CipherSuite) -> Option<usize> {
        let lengths = suite.lengths();
        super::frame::MESSAGE_HEADER_LENGTH
            .checked_add(lengths.hash)?
            .checked_add(lengths.hash)?
            .checked_add(lengths.encapsulation)
    }
}

impl<'a> Element<'a> for OwnerRequest<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::OwnerRequest, OWNER_REQUEST, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            recipient: fields.bytes(lengths.hash, OWNER_REQUEST_RECIPIENT)?,
            recipient_session: fields.bytes(lengths.hash, OWNER_REQUEST_SESSION)?,
            enc: fields.bytes(lengths.encapsulation, OWNER_REQUEST_ENC)?,
            ciphertext: fields.take_rest(),
        };
        if message.ciphertext.len() < shortest_ciphertext(suite) {
            return Err(DecodeError::malformed(OWNER_REQUEST_CIPHERTEXT));
        }
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        if self.ciphertext.len() < shortest_ciphertext(suite) {
            return Err(EncodeError::new(EncodeProblem::FieldLength, OWNER_REQUEST_CIPHERTEXT));
        }
        write_message(sink, MessageKind::OwnerRequest, self.minor_version, &[], None, Extent::Whole, &|sink| {
            put_fixed(sink, self.recipient, lengths.hash, OWNER_REQUEST_RECIPIENT)?;
            put_fixed(sink, self.recipient_session, lengths.hash, OWNER_REQUEST_SESSION)?;
            put_fixed(sink, self.enc, lengths.encapsulation, OWNER_REQUEST_ENC)?;
            sink.put(self.ciphertext, OWNER_REQUEST_CIPHERTEXT)
        })
    }
}

const CONTENT_MESSAGES: Place = Place::new("OwnerRequestContent", "messages", "11.3");

/// One message that an owner request carries (format 11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerRequestMessage<'a> {
    /// A `FullGroupState`.
    FullGroupState(FullGroupState<'a>),
    /// An `OwnerKeyUpdate`.
    OwnerKeyUpdate(OwnerKeyUpdate<'a>),
    /// A `GroupClosure`.
    GroupClosure(GroupClosure<'a>),
    /// An `OwnerRequestAuthorization`.
    Authorization(OwnerRequestAuthorization<'a>),
}

impl<'a> OwnerRequestMessage<'a> {
    /// Reads the next message by its own header, naming the rule that message itself breaks.
    fn read_by_kind(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let header = read_message_header(reader.peek_rest())?;
        match header.kind {
            MessageKind::FullGroupState => FullGroupState::read(reader, suite).map(Self::FullGroupState),
            MessageKind::OwnerKeyUpdate => OwnerKeyUpdate::read(reader, suite).map(Self::OwnerKeyUpdate),
            MessageKind::GroupClosure => GroupClosure::read(reader, suite).map(Self::GroupClosure),
            MessageKind::OwnerRequestAuthorization => {
                OwnerRequestAuthorization::read(reader, suite).map(Self::Authorization)
            }
            _ => Err(DecodeError::malformed(CONTENT_MESSAGES)),
        }
    }
}

impl<'a> Element<'a> for OwnerRequestMessage<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        // Inside an opened request a message that breaks any rule of format 3.5, or of a kind the
        // content may not hold, known or not, makes the whole request malformed (format 11.3). The
        // place stays that of the rule broken.
        Self::read_by_kind(reader, suite).map_err(|error| DecodeError::malformed(error.place))
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        match self {
            Self::FullGroupState(message) => message.write(suite, sink),
            Self::OwnerKeyUpdate(message) => message.write(suite, sink),
            Self::GroupClosure(message) => message.write(suite, sink),
            Self::Authorization(message) => message.write(suite, sink),
        }
    }
}

/// `OwnerRequestContent` (format 11.3): whole messages, each read by its own header, of four
/// kinds, with at most one `OwnerRequestAuthorization`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRequestContent<'a> {
    /// `messages`, checked whole when read.
    messages: &'a [u8],
    suite: CipherSuite,
}

/// Iterates over the messages of an owner request content.
#[derive(Clone, Debug)]
pub struct OwnerRequestMessages<'a> {
    reader: Reader<'a>,
    suite: CipherSuite,
}

impl<'a> Iterator for OwnerRequestMessages<'a> {
    type Item = Result<OwnerRequestMessage<'a>, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        let item = OwnerRequestMessage::read(&mut self.reader, self.suite);
        if item.is_err() {
            self.reader.take_rest();
        }
        Some(item)
    }
}

impl<'a> OwnerRequestContent<'a> {
    /// Reads the whole plaintext of an opened owner request (format 11.3).
    ///
    /// # Errors
    ///
    /// [`Check::Malformed`] for a message of another kind, a second authorization, a message that
    /// breaks any rule of format 3.5, or bytes beyond the `messages` field.
    pub fn decode(plaintext: &'a [u8], suite: CipherSuite) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(plaintext);
        let messages = read_opaque_list(&mut reader, LengthWidth::Four, 0, four_byte_ceiling(), CONTENT_MESSAGES)?;
        finish_without_tail(&reader, CONTENT_MESSAGES)?;
        let content = Self { messages, suite };
        content.check_messages()?;
        Ok(content)
    }

    /// The content holding `messages`, the encoded messages one after another, checked as
    /// [`OwnerRequestContent::decode`] checks them.
    ///
    /// # Errors
    ///
    /// As [`OwnerRequestContent::decode`].
    pub fn from_messages(messages: &'a [u8], suite: CipherSuite) -> Result<Self, DecodeError> {
        let content = Self { messages, suite };
        content.check_messages()?;
        Ok(content)
    }

    fn check_messages(&self) -> Result<(), DecodeError> {
        let mut authorizations: usize = 0;
        for message in self {
            if let OwnerRequestMessage::Authorization(_) = message? {
                if authorizations > 0 {
                    return Err(DecodeError::malformed(CONTENT_MESSAGES));
                }
                authorizations = authorizations.saturating_add(1);
            }
        }
        Ok(())
    }

    /// The messages, in order.
    #[must_use]
    pub const fn iter(&self) -> OwnerRequestMessages<'a> {
        OwnerRequestMessages { reader: Reader::new(self.messages), suite: self.suite }
    }

    /// The encoded messages, without the length.
    #[must_use]
    pub const fn encoded(&self) -> &'a [u8] {
        self.messages
    }

    /// Writes the plaintext of the content.
    ///
    /// # Errors
    ///
    /// The messages are too long for the list, or the sink is full.
    pub fn encode<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        write_opaque_list(sink, self.messages, LengthWidth::Four, 0, four_byte_ceiling(), CONTENT_MESSAGES)
    }
}

/// The ceiling of a list of four-byte width, in bytes, as the platform holds it.
fn four_byte_ceiling() -> usize {
    usize::try_from(FOUR_BYTE_LIST_CEILING).unwrap_or(usize::MAX)
}

impl<'a> IntoIterator for &OwnerRequestContent<'a> {
    type Item = Result<OwnerRequestMessage<'a>, DecodeError>;
    type IntoIter = OwnerRequestMessages<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

const AUTHORIZATION: Place = Place::new("OwnerRequestAuthorization", "header", "11.3");
const AUTHORIZATION_RECIPIENT: Place = Place::new("OwnerRequestAuthorization", "recipient", "11.3");
const AUTHORIZATION_SESSION: Place = Place::new("OwnerRequestAuthorization", "recipient_session", "11.3");
const AUTHORIZATION_REQUEST: Place = Place::new("OwnerRequestAuthorization", "request_ref", "11.3");
const AUTHORIZATION_SIGNATURE: Place = Place::new("OwnerRequestAuthorization", "owner_signature", "11.3");

/// `OwnerRequestAuthorization` (format 11.3), signed by the group owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRequestAuthorization<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `recipient`, Nh bytes.
    pub recipient: &'a [u8],
    /// `recipient_session`, Nh bytes.
    pub recipient_session: &'a [u8],
    /// `request_ref`, Nh bytes.
    pub request_ref: &'a [u8],
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `owner_signature`, Nso bytes.
    pub owner_signature: &'a [u8],
}

impl OwnerRequestAuthorization<'_> {
    /// Writes the to-be-signed bytes (format 3.4).
    ///
    /// # Errors
    ///
    /// A field has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let signature = SignatureField {
            bytes: self.owner_signature,
            length: lengths.owner_signature,
            place: AUTHORIZATION_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::OwnerRequestAuthorization,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_fixed(sink, self.recipient, lengths.hash, AUTHORIZATION_RECIPIENT)?;
                put_fixed(sink, self.recipient_session, lengths.hash, AUTHORIZATION_SESSION)?;
                put_fixed(sink, self.request_ref, lengths.hash, AUTHORIZATION_REQUEST)
            },
        )
    }
}

impl<'a> Element<'a> for OwnerRequestAuthorization<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::OwnerRequestAuthorization, AUTHORIZATION, suite)?;
        let signed = frame.signed(lengths.owner_signature, AUTHORIZATION_SIGNATURE)?;
        let mut fields = signed.fields;
        Ok(Self {
            minor_version: signed.minor_version,
            recipient: fields.bytes(lengths.hash, AUTHORIZATION_RECIPIENT)?,
            recipient_session: fields.bytes(lengths.hash, AUTHORIZATION_SESSION)?,
            request_ref: fields.bytes(lengths.hash, AUTHORIZATION_REQUEST)?,
            tail: read_tail(&mut fields, signed.minor_version)?,
            owner_signature: signed.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

const HOST_RESPONSE: Place = Place::new("HostResponse", "header", "11.4");
const HOST_RESPONSE_REQUEST: Place = Place::new("HostResponse", "request_ref", "11.4");
const HOST_RESPONSE_NONCE: Place = Place::new("HostResponse", "response_nonce", "11.4");
const HOST_RESPONSE_CIPHERTEXT: Place = Place::new("HostResponse", "ciphertext", "11.4");

/// `HostResponse` (format 11.4): the answer to one owner request, sealed for the tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostResponse<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `request_ref`, Nh bytes.
    pub request_ref: &'a [u8],
    /// `response_nonce`, Nr bytes.
    pub response_nonce: &'a [u8],
    /// `ciphertext`: the sealed `HostResponseContent`, to the end of the message.
    pub ciphertext: &'a [u8],
}

impl<'a> HostResponse<'a> {
    /// The associated data of the sealing: the bytes of `message`, the `HostResponse` this value
    /// was read from, from `major_version` to the end of `response_nonce` (format 11.4).
    ///
    /// # Errors
    ///
    /// `message` is shorter than the clear part of this response.
    pub fn associated_data(&self, message: &'a [u8], suite: CipherSuite) -> Result<&'a [u8], DecodeError> {
        let lengths = suite.lengths();
        let clear = super::frame::MESSAGE_HEADER_LENGTH
            .checked_add(lengths.hash)
            .and_then(|length| length.checked_add(lengths.response_nonce))
            .ok_or(DecodeError::new(Check::Length, HOST_RESPONSE))?;
        message.get(..clear).ok_or(DecodeError::new(Check::Length, HOST_RESPONSE))
    }
}

impl<'a> Element<'a> for HostResponse<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::HostResponse, HOST_RESPONSE, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            request_ref: fields.bytes(lengths.hash, HOST_RESPONSE_REQUEST)?,
            response_nonce: fields.bytes(lengths.response_nonce, HOST_RESPONSE_NONCE)?,
            ciphertext: fields.take_rest(),
        };
        if message.ciphertext.len() < shortest_ciphertext(suite) {
            return Err(DecodeError::malformed(HOST_RESPONSE_CIPHERTEXT));
        }
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        if self.ciphertext.len() < shortest_ciphertext(suite) {
            return Err(EncodeError::new(EncodeProblem::FieldLength, HOST_RESPONSE_CIPHERTEXT));
        }
        write_message(sink, MessageKind::HostResponse, self.minor_version, &[], None, Extent::Whole, &|sink| {
            put_fixed(sink, self.request_ref, lengths.hash, HOST_RESPONSE_REQUEST)?;
            put_fixed(sink, self.response_nonce, lengths.response_nonce, HOST_RESPONSE_NONCE)?;
            sink.put(self.ciphertext, HOST_RESPONSE_CIPHERTEXT)
        })
    }
}

const RESPONSE_REQUESTS: Place = Place::new("HostResponseContent", "admission_requests", "11.4");

/// `HostResponseContent` (format 11.4): at most `max_members` admission requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostResponseContent<'a> {
    /// `admission_requests`.
    pub admission_requests: List<'a, AdmissionRequest<'a>>,
}

impl<'a> HostResponseContent<'a> {
    /// Reads the whole plaintext of an opened host response (format 11.4).
    ///
    /// # Errors
    ///
    /// A malformed list, an admission request that breaks a rule of format 3.5, or bytes beyond
    /// the list.
    pub fn decode(plaintext: &'a [u8], suite: CipherSuite) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(plaintext);
        let admission_requests =
            List::read(&mut reader, suite, LengthWidth::Four, MAX_MEMBER_LIST_ELEMENTS, RESPONSE_REQUESTS)?;
        finish_without_tail(&reader, RESPONSE_REQUESTS)?;
        Ok(Self { admission_requests })
    }

    /// Writes the plaintext of the content.
    ///
    /// # Errors
    ///
    /// The list is too long or was read in another suite than `suite`, or the sink is full.
    pub fn encode<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.admission_requests.write(sink, suite, LengthWidth::Four, MAX_MEMBER_LIST_ELEMENTS, RESPONSE_REQUESTS)
    }
}
